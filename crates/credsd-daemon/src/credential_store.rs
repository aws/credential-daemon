//! In-memory credential cache with background provider refresh.

use std::collections::HashMap;
use std::sync::Arc;

use chrono::Utc;
use credsd_core::log::escape_log;
use tokio::sync::RwLock;
use tracing::{error, info, warn};

use crate::config::credentials::{CredentialSource, CredentialSources};
use crate::config::platform::caller_root;
use crate::credentials::Credentials;
use crate::encryption::EncryptionService;
use crate::providers::aws_login::AwsLoginProvider;
use crate::providers::client_credentials::ClientCredentialsProvider;
use crate::providers::iam_user::SessionTokenProvider;
#[cfg(feature = "jwt-bearer")]
use crate::providers::jwt_bearer::JwtBearerProvider;
use crate::providers::oauth::AwsWebIdentityProvider;
use crate::providers::roles_anywhere::RolesAnywhereProvider;
use crate::providers::sso::SsoProvider;
use crate::providers::{CredentialProvider, ReauthInput, Renewed, Renewer};
use credsd_core::credentials::CredentialData;
use credsd_core::error::DaemonError;
use credsd_core::policy::PolicyDocument;
use credsd_core::providers::scope::{self, Failure, Layer, LayerError};

/// Outcome of a credential lookup, so the HTTP layer can tell three cases apart instead of
/// collapsing them to one 404: creds to serve, a re-auth the user must run, or an env the
/// daemon knows nothing about (also the terminal state of a transient renewal failure with no
/// valid cache to fall back on).
///
/// `ReauthRequired` carries the provider-declared [`ReauthInput`] — what the user must supply
/// to re-authenticate — so a consumer can prompt without knowing the provider.
pub enum Lookup {
    Ready(Credentials),
    ReauthRequired(ReauthInput),
    /// Renewal failed with a real error and no valid cache remains — the credential is
    /// configured but could not be renewed (throttling, a 5xx, network). A `roles-anywhere`
    /// failure arrives here whatever it was, a rejected or expired certificate included, because
    /// that source classifies none of its failures. The `String` is the provider's cause,
    /// surfaced to the caller so a failure reads as its actual reason, not as a missing env.
    /// Every provider reaches this the same way: a `renew()` that returns `Err`.
    Unavailable(String),
    /// The same, for a renewal the provider refused: a retry clears an `Unavailable` and never a
    /// `Refused`.
    Refused(String),
    /// The same, for a stored setting the provider refuses to act on: only the user clears it.
    Invalid(String),
    Unknown,
}

#[cfg(test)]
impl Lookup {
    fn is_ready(&self) -> bool {
        matches!(self, Lookup::Ready(_))
    }
    fn is_reauth(&self) -> bool {
        matches!(self, Lookup::ReauthRequired(_))
    }
    fn is_unknown(&self) -> bool {
        matches!(self, Lookup::Unknown)
    }
}

/// In-memory credential cache with background refresh from configured providers.
///
/// Providers and cache entries are keyed by *credential* (the `credentials.toml` entry), not
/// by env, so envs sharing a credential share one provider, one cache entry, and one refresh
/// timer. A credential is the addressable atom: a provider is built for **every** defined
/// credential, so an ad-hoc request (`credsd get --credential X`, or an inline `exec
/// --credential X`) resolves any credential, not only those a configured env references.
///
/// Two lookup keys: by env name (`get`, which resolves the env's default/first credential —
/// what the container endpoint carries) and by credential name (`get_credential`, what
/// `credential_process` invocations and ad-hoc composition carry).
pub struct CredentialStore {
    /// Keyed by `(caller uid, credential name)`, not by name alone: the cache is partitioned
    /// per caller so a serve-time lookup is impossible without a kernel-verified caller
    /// dimension. In single-user runs there is exactly one uid, so this collapses to the
    /// previous one-entry-per-credential behavior.
    cache: Arc<RwLock<HashMap<CacheKey, Credentials>>>,
    /// One turn lock per credential, so concurrent renewals of it, whatever pair each asks for,
    /// queue rather than racing on its rotating refresh token. See `renew_single_flight`.
    renew_turns: std::sync::Mutex<RenewTurns>,
    providers: Arc<HashMap<String, Box<dyn CredentialProvider>>>,
    /// Credentials any configured env references — the set warmed by the background loop.
    /// Ad-hoc-only credentials (built as providers but referenced by no env) are refreshed
    /// only once fetched on demand, so an unused credential costs no refresh traffic.
    warm_set: Arc<std::collections::HashSet<String>>,
    /// This caller's bootstrap/login write lock — the same one `commit_bootstrap` and
    /// `profile/import` take. A background or on-demand renewal writes sealed material into the
    /// same per-credential directory a staged bootstrap installs into; without sharing this lock
    /// the two can interleave and leave a newer config pointing at an older renewal's bytes, or
    /// vice versa.
    bootstrap_lock: Arc<tokio::sync::Mutex<()>>,
    /// Run under `bootstrap_lock` before every renewal, since a renewal seals material the
    /// caller's records name (drift-detection Requirement 5.8).
    records_check: RecordsCheck,
    /// Each bounded credential's narrowed session, beside its base session in `cache` and keyed
    /// the same way, so a session minted for one role pair is never served for another
    /// (`scoped-credentials` design Decision 4). Never holds a request-scoped session.
    bounded: Arc<RwLock<HashMap<CacheKey, BoundedEntry>>>,
    /// Replaces the regional STS endpoint for scope layers, for tests.
    sts_endpoint: Option<String>,
}

/// A bounded session and what it was minted from. Served only while both still hold: the
/// boundary is the current one, and the base session is the one it narrowed.
#[derive(Clone)]
struct BoundedEntry {
    digest: String,
    base_access_key: String,
    creds: Credentials,
}

/// What [`CredentialStore::serve_scoped`] produced.
pub enum Scoped {
    /// Narrowed material. `minted_for_request` when a requested scope was applied, so the
    /// session belongs to this request alone (`scoped-credentials` Requirement 4.3).
    Ready {
        creds: Credentials,
        minted_for_request: bool,
    },
    /// No base session to narrow: the lookup's own outcome, never `Ready`.
    Base(Lookup),
    /// A layer failed. `boundary_applied` says whether a boundary layer succeeded before a
    /// failed requested-scope layer, which decides the remediation (Requirement 5.5).
    Refused {
        layer: Layer,
        error: LayerError,
        boundary_applied: bool,
    },
}

/// The shared drift check for a caller uid, as a renewal runs it; `Err` says why the records are
/// not verified.
/// Takes the proof of the write lock, so it can only run inside the hold the renewal seals under.
pub type RecordsCheck =
    Arc<dyn Fn(&crate::server::write_lock::Held<'_>, u32) -> Result<(), String> + Send + Sync>;

/// A check that always passes, for stores whose records the test does not provision.
#[cfg(test)]
pub(crate) fn records_verified() -> RecordsCheck {
    Arc::new(|_, _| Ok(()))
}

/// Keyed by `(uid, credential)`, not by pair: one credential's pairs share its rotating refresh
/// token, and a key per pair would let a caller grow this map with every pair it names.
type RenewTurns = HashMap<(u32, String), Arc<tokio::sync::Mutex<()>>>;

/// `(uid, credential, pair)`, where `pair` is a selected `(account_id, role_name)` and `None` is
/// the credential's stored one (credential-retrieval-api Requirement 17 AC 6).
type CacheKey = (u32, String, Option<(String, String)>);

/// A renewal's claim on the caller's write lock.
///
/// The wait is the bound `credsd_core::rpc::uds::call_blocking` uses for "the daemon accepted the
/// connection but is taking too long": `get_by_credential` is on the serving path, and a login can
/// hold this lock for its whole interactive step, so a renewal queued behind one gives up on that
/// budget and falls through to its cache/reauth/failure precedence rather than parking the caller.
///
/// The hold allows two HTTP round trips at the 30-second per-request ceiling the provider clients
/// set, which is the shape of every unattended renewal (refresh grant, then credential exchange).
/// Past that the request is not going to answer, and the writers queued behind it should not keep
/// waiting on it.
#[cfg(not(test))]
const RENEWAL_LOCK_BUDGET: crate::server::write_lock::Budget = crate::server::write_lock::Budget {
    wait: std::time::Duration::from_secs(10),
    hold: std::time::Duration::from_secs(60),
};
/// Shorter under test so the wait is reachable without a minute-long test. The hold stays in
/// seconds: the first provider call in a test process pays around 250 ms of one-time client
/// initialisation, so a hold near that cancels the body before the request is even issued, and
/// whichever test ran first would fail. Same code path.
#[cfg(test)]
const RENEWAL_LOCK_BUDGET: crate::server::write_lock::Budget = crate::server::write_lock::Budget {
    wait: std::time::Duration::from_millis(50),
    hold: std::time::Duration::from_secs(5),
};

/// The provider for `source`, sealing and reading its material under `data_dir`, or `None` for a
/// source this build cannot serve. A bootstrap builds one over its staging directory to try a
/// boundary on the session it just signed in (`scoped-credentials` Requirement 3.8).
pub(crate) fn build_provider(
    credential_name: &str,
    source: &CredentialSource,
    encryption: &Arc<EncryptionService>,
    data_dir: std::path::PathBuf,
) -> Option<Box<dyn CredentialProvider>> {
    let credential_name = credential_name.to_owned();
    let encryption = encryption.clone();
    match source {
        CredentialSource::AwsIdcSso(sso_cfg) => {
            let provider = SsoProvider::new(
                credential_name.clone(),
                sso_cfg.clone(),
                encryption.clone(),
                data_dir.clone(),
            );
            return Some(Box::new(provider));
        }
        CredentialSource::StaticSecret(cfg) => {
            let provider = credsd_core::providers::static_secret::StaticSecretProvider::new(
                credential_name.clone(),
                cfg.clone(),
                encryption.clone(),
                data_dir.clone(),
            );
            return Some(Box::new(provider));
        }
        CredentialSource::AwsIamUser(cfg) => {
            let provider = SessionTokenProvider::new(
                credential_name.clone(),
                cfg.clone(),
                encryption.clone(),
                data_dir.clone(),
            );
            return Some(Box::new(provider));
        }
        CredentialSource::AwsRolesAnywhere(cfg) => {
            let provider = RolesAnywhereProvider::new(
                credential_name.clone(),
                cfg.clone(),
                encryption.clone(),
                data_dir.clone(),
            );
            return Some(Box::new(provider));
        }
        CredentialSource::AwsWebIdentity(cfg) => {
            match AwsWebIdentityProvider::new(
                credential_name.clone(),
                cfg.clone(),
                encryption.clone(),
                data_dir.clone(),
            ) {
                Ok(provider) => {
                    return Some(Box::new(provider));
                }
                Err(e) => {
                    tracing::error!(
                        credential = %credential_name,
                        error = %e,
                        "failed to build HTTP client; credential will be unavailable"
                    );
                }
            }
        }
        CredentialSource::AwsLogin(cfg) => {
            match AwsLoginProvider::new(
                credential_name.clone(),
                cfg.clone(),
                encryption.clone(),
                data_dir.clone(),
            ) {
                Ok(provider) => {
                    return Some(Box::new(provider));
                }
                Err(e) => {
                    tracing::error!(
                        credential = %credential_name,
                        error = %e,
                        "failed to build HTTP client; credential will be unavailable"
                    );
                }
            }
        }
        CredentialSource::Jwt(cfg) => {
            let provider = credsd_core::providers::jwt::JwtProvider::new(
                credential_name.clone(),
                cfg.clone(),
                encryption.clone(),
                data_dir.clone(),
            );
            return Some(Box::new(provider));
        }
        CredentialSource::Oauth(cfg) => {
            let data_dir = data_dir.clone();
            match ClientCredentialsProvider::new(
                credential_name.clone(),
                cfg.clone(),
                data_dir,
                encryption.clone(),
            ) {
                Ok(provider) => {
                    return Some(Box::new(provider));
                }
                Err(e) => {
                    warn!(credential = %credential_name, error = %escape_log(&e), "cannot build OAuth client, skipping")
                }
            }
        }
        #[cfg(feature = "jwt-bearer")]
        CredentialSource::JwtBearer(cfg) => {
            let data_dir = data_dir.clone();
            match JwtBearerProvider::new(cfg.clone(), encryption.clone(), data_dir) {
                Ok(provider) => {
                    warn!(credential = %credential_name, "jwt-bearer is experimental and subject to change");
                    return Some(Box::new(provider));
                }
                Err(e) => {
                    warn!(credential = %credential_name, error = %escape_log(&e), "cannot build JWT bearer client, skipping")
                }
            }
        }
        #[cfg(not(feature = "jwt-bearer"))]
        CredentialSource::JwtBearer(_) => {
            warn!(credential = %credential_name, "JWT bearer is not in this build, skipping");
        }
        CredentialSource::Unsupported => {
            info!(credential = %credential_name, "credential source not yet implemented, skipping");
        }
    }
    None
}

/// STS rejected the calling session and no different one could be had: a re-authentication.
fn invalid_session(bounded: bool) -> Scoped {
    Scoped::Refused {
        layer: if bounded {
            Layer::Boundary
        } else {
            Layer::Scope
        },
        error: LayerError {
            failure: Failure::InvalidSession,
            sts_code: None,
        },
        boundary_applied: false,
    }
}

/// The access key id of session material, which identifies the base session a bounded one narrowed.
fn access_key(creds: &Credentials) -> String {
    match &creds.data {
        CredentialData::SessionCredentials { access_key, .. } => access_key.clone(),
        _ => String::new(),
    }
}

/// A cached credential may be served only with a minute of margin, so it does not expire in the
/// caller's hands. No stated expiry means it cannot go stale.
fn servable(creds: &Credentials) -> bool {
    creds
        .expires_at
        .is_none_or(|at| at.signed_duration_since(Utc::now()).num_seconds() > 60)
}

impl CredentialStore {
    pub fn new(
        uid: u32,
        credentials: &CredentialSources,
        encryption: Arc<EncryptionService>,
        bootstrap_lock: Arc<tokio::sync::Mutex<()>>,
        records_check: RecordsCheck,
    ) -> Self {
        let mut providers: HashMap<String, Box<dyn CredentialProvider>> = HashMap::new();
        // Every defined credential is warmed: a credential is served by name whether or not an
        // env composes it (credential-retrieval-api Requirement 16 AC 4).
        let warm_set: std::collections::HashSet<String> = credentials.keys().cloned().collect();

        // Build a provider for every defined credential, so any credential is addressable by
        // name.
        for (credential_name, source) in credentials {
            let data_dir = caller_root(uid).join("credentials").join(credential_name);
            if let Some(provider) = build_provider(credential_name, source, &encryption, data_dir) {
                providers.insert(credential_name.clone(), provider);
            }
        }

        Self {
            cache: Arc::new(RwLock::new(HashMap::new())),
            renew_turns: std::sync::Mutex::new(HashMap::new()),
            providers: Arc::new(providers),
            warm_set: Arc::new(warm_set),
            bootstrap_lock,
            records_check,
            bounded: Arc::new(RwLock::new(HashMap::new())),
            sts_endpoint: None,
        }
    }

    /// The endpoint scope layers go to in place of the regional one, set only by tests.
    pub fn sts_endpoint(&self) -> Option<&str> {
        self.sts_endpoint.as_deref()
    }

    /// Point scope layers at `endpoint` rather than the regional STS endpoint.
    pub fn with_sts_endpoint(mut self, endpoint: Option<String>) -> Self {
        self.sts_endpoint = endpoint;
        self
    }

    /// Serve `credential` narrowed by its `boundary` and then by a requested `scope`, each a
    /// layer sent to `region`'s STS endpoint (`scoped-credentials` Requirements 2-6). The base
    /// session is never returned.
    ///
    /// When STS rejects the session a layer was called with as invalid or expired, the base
    /// session is discarded and the whole chain is tried once more, which renews it for a source
    /// that renews unattended. A second rejection is a re-authentication.
    pub async fn serve_scoped(
        &self,
        uid: u32,
        credential: &str,
        pair: Option<(&str, &str)>,
        boundary: Option<&PolicyDocument>,
        scope: Option<&PolicyDocument>,
        region: &str,
    ) -> Scoped {
        let key: CacheKey = (
            uid,
            credential.to_owned(),
            pair.map(|(a, r)| (a.to_owned(), r.to_owned())),
        );
        let rejected = |s: &Scoped| matches!(s, Scoped::Refused { error, .. } if error.failure == Failure::InvalidSession);
        let mut served = self.chain(&key, pair, boundary, scope, region, None).await;
        if rejected(&served) {
            warn!(credential = %credential, "STS rejected the base session; renewing it once");
            let spent = self
                .cache
                .write()
                .await
                .remove(&key)
                .map(|c| access_key(&c));
            self.bounded.write().await.remove(&key);
            served = self
                .chain(&key, pair, boundary, scope, region, spent.as_deref())
                .await;
            match &served {
                // Nothing to renew from: a source with no unattended renewal is a re-auth.
                Scoped::Base(Lookup::Unknown | Lookup::ReauthRequired(_)) => {
                    served = invalid_session(boundary.is_some());
                }
                s if rejected(s) => {
                    self.cache.write().await.remove(&key);
                }
                _ => {}
            }
        }
        served
    }

    async fn chain(
        &self,
        key: &CacheKey,
        pair: Option<(&str, &str)>,
        boundary: Option<&PolicyDocument>,
        scope: Option<&PolicyDocument>,
        region: &str,
        spent: Option<&str>,
    ) -> Scoped {
        let credential = key.1.as_str();
        let base = match self.get_by_credential(key.0, credential, pair).await {
            Lookup::Ready(creds) => creds,
            other => return Scoped::Base(other),
        };
        // A renewal that hands back the session STS just rejected, as a source that reloads a
        // sealed session does, is not sent again: the same request cannot succeed (Requirement 6.2).
        if spent.is_some_and(|spent| spent == access_key(&base)) {
            return invalid_session(boundary.is_some());
        }
        let target = scope::Target {
            region,
            endpoint: self.sts_endpoint.as_deref(),
        };
        // How many layers the requested-scope session carries: it sits above the boundary.
        let (session, scope_layers) = match boundary {
            Some(boundary) => match self.bounded_session(key, &base, boundary, &target).await {
                Ok(bounded) => (bounded, 2),
                Err(error) => {
                    return Scoped::Refused {
                        layer: Layer::Boundary,
                        error,
                        boundary_applied: false,
                    }
                }
            },
            None => (base, 1),
        };
        let Some(scope_doc) = scope else {
            return Scoped::Ready {
                creds: session,
                minted_for_request: false,
            };
        };
        let description = scope::description(Layer::Scope, credential, scope_doc);
        match scope::apply(&session, &target, scope_doc, &description, scope_layers).await {
            Ok(creds) => Scoped::Ready {
                creds,
                minted_for_request: true,
            },
            Err(error) => Scoped::Refused {
                layer: Layer::Scope,
                error,
                boundary_applied: boundary.is_some(),
            },
        }
    }

    /// The bounded session for `base`: the cached one when it was minted under this boundary from
    /// this base session, otherwise a fresh layer. When minting fails, a bounded session minted
    /// under the current boundary stays servable until it expires; it is no broader than what was
    /// already served (Requirement 6.1). The base session is never served in its place.
    async fn bounded_session(
        &self,
        key: &CacheKey,
        base: &Credentials,
        boundary: &PolicyDocument,
        target: &scope::Target<'_>,
    ) -> Result<Credentials, LayerError> {
        let digest = boundary.digest();
        let base_access_key = access_key(base);
        let current = self.bounded.read().await.get(key).cloned();
        if let Some(entry) = current
            .as_ref()
            .filter(|e| e.digest == digest && e.base_access_key == base_access_key)
            .filter(|e| servable(&e.creds))
        {
            return Ok(entry.creds.clone());
        }
        let description = scope::description(Layer::Boundary, &key.1, boundary);
        match scope::apply(base, target, boundary, &description, 1).await {
            Ok(creds) => {
                let mut bounded = self.bounded.write().await;
                bounded.retain(|_, e| !e.creds.is_expired());
                bounded.insert(
                    key.clone(),
                    BoundedEntry {
                        digest,
                        base_access_key,
                        creds: creds.clone(),
                    },
                );
                Ok(creds)
            }
            Err(error) if error.failure != Failure::InvalidSession => {
                match current.filter(|e| e.digest == digest && servable(&e.creds)) {
                    Some(previous) => {
                        warn!(
                            credential = %key.1,
                            reason = error.reason().unwrap_or("unavailable"),
                            "could not re-mint the bounded session; serving the current one until it expires"
                        );
                        Ok(previous.creds)
                    }
                    None => Err(error),
                }
            }
            Err(error) => Err(error),
        }
    }

    /// Resolve a single credential by name, independent of any env. This is what
    /// `credential_process` (`credsd get --credential X`) and ad-hoc composition carry.
    pub async fn get_credential(&self, uid: u32, credential: &str) -> Lookup {
        self.get_by_credential(uid, credential, None).await
    }

    /// Resolve another account and role of a credential's sign-in. A source with no role choice
    /// is a miss, never its stored material.
    pub async fn get_role_credential(
        &self,
        uid: u32,
        credential: &str,
        account_id: &str,
        role_name: &str,
    ) -> Lookup {
        self.get_by_credential(uid, credential, Some((account_id, role_name)))
            .await
    }

    /// The turn every renewal of one credential queues on, so a caller queued behind one reuses
    /// its entry instead of spending the rotating refresh token again.
    fn renew_turn(&self, uid: u32, credential: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut turns = self.renew_turns.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(turns.entry((uid, credential.to_owned())).or_default())
    }

    /// Run `call` the way a renewal runs: under the caller's per-uid write lock on
    /// `RENEWAL_LOCK_BUDGET`, with the shared records check inside the hold.
    ///
    /// Renewal writes into the same per-credential directory a staged bootstrap installs
    /// into, so it runs under the same per-uid lock `commit_bootstrap` takes — otherwise a
    /// renewal can land mid-install and leave config pointing at one provider's material
    /// while an older or newer provider's bytes are sealed under it. Bounded on both sides by
    /// `RENEWAL_LOCK_BUDGET`; the error is the provider cause `get_by_credential` already
    /// routes to its cache/reauth/`Unavailable` precedence. The drift check runs inside the
    /// hold, so a hand-edit landing after this state loaded is refused before anything seals.
    ///
    /// A `credential/accounts` or `credential/roles` listing refreshes the same sealed token
    /// through here (`credential-retrieval-api` Requirement 17 AC 14): a second lock of its own
    /// would skip the check and race this one on the rotating refresh token.
    pub(crate) async fn under_renewal_lock<T>(
        &self,
        uid: u32,
        call: impl AsyncFnOnce() -> crate::error::Result<T>,
    ) -> crate::error::Result<T> {
        crate::server::write_lock::under(
            &self.bootstrap_lock,
            uid,
            RENEWAL_LOCK_BUDGET,
            async |held| {
                (self.records_check)(&held, uid).map_err(|reason| {
                    crate::error::DaemonError::provider(format!(
                        "renewal refused: the credential records are not verified: {reason}"
                    ))
                })?;
                call().await
            },
        )
        .await
        .map_err(|expired| {
            crate::error::DaemonError::provider(format!(
                "renewal deferred: {} ({}s)",
                match expired {
                    crate::server::write_lock::Expired::Wait =>
                        "another write for this user is in progress",
                    crate::server::write_lock::Expired::Hold => "the provider did not answer",
                },
                expired.limit(RENEWAL_LOCK_BUDGET).as_secs(),
            ))
        })?
    }

    /// Renew `key` if `due` says the cached entry (or its absence) needs it. Callers queue on a
    /// per-credential lock and `due` is checked again once each holds it, so a caller queued
    /// behind a renewal reuses that entry instead of spending the rotating refresh token again.
    /// `None` means the entry was already fresh enough by the time the lock was taken.
    async fn renew_single_flight(
        &self,
        key: &CacheKey,
        renewer: &dyn Renewer,
        due: impl Fn(Option<&Credentials>) -> bool,
    ) -> crate::error::Result<Option<Renewed>> {
        let turn = self.renew_turn(key.0, &key.1);
        let _turn = turn.lock().await;

        if !due(self.cache.read().await.get(key)) {
            return Ok(None);
        }
        let renewed = self
            .under_renewal_lock(key.0, async || renewer.renew().await)
            .await?;
        if let Renewed::Ready(creds) = &renewed {
            // An expired entry is never served, so it goes: what stays is unexpired material for
            // pairs the sign-in actually granted, which Identity Center bounds, not the caller.
            let mut cache = self.cache.write().await;
            cache.retain(|_, c| !c.is_expired());
            cache.insert(key.clone(), creds.clone());
        }
        Ok(Some(renewed))
    }

    async fn get_by_credential(
        &self,
        uid: u32,
        credential: &str,
        pair: Option<(&str, &str)>,
    ) -> Lookup {
        let provider = self.providers.get(credential);
        let selected = match pair {
            Some((account_id, role_name)) => {
                match provider.and_then(|p| p.role_renewer(account_id, role_name)) {
                    Some(renewer) => Some(renewer),
                    None => return Lookup::Unknown,
                }
            }
            None => None,
        };
        let key = (
            uid,
            credential.to_string(),
            pair.map(|(a, r)| (a.to_owned(), r.to_owned())),
        );
        {
            let cache = self.cache.read().await;
            if let Some(creds) = cache.get(&key).filter(|c| servable(c)) {
                return Lookup::Ready(creds.clone());
            }
        }

        // A re-auth-only source (`renewer() == None`) has no unattended renewal, so the
        // daemon can only serve what an earlier interactive setup left in cache. A renewal
        // that returns `ReauthRequired` is remembered so it can surface to the caller if no
        // still-valid cache entry exists; a transient `Err` is logged and left to retry.
        // Either way we never serve an expired entry — that would keep the daemon handing out
        // dead credentials until the next successful renewal.
        let mut reauth: Option<ReauthInput> = None;
        let mut failure: Option<DaemonError> = None;
        let renewer = match &selected {
            Some(renewer) => Some(renewer.as_ref()),
            None => provider.and_then(|p| p.renewer()),
        };
        if let Some(renewer) = renewer {
            match self
                .renew_single_flight(&key, renewer, |c| !c.is_some_and(servable))
                .await
            {
                Ok(Some(Renewed::Ready(creds))) => return Lookup::Ready(creds),
                Ok(Some(Renewed::ReauthRequired(input))) => {
                    warn!(credential = %credential, input = input.kind(), "credential requires re-authentication");
                    reauth = Some(input);
                }
                // Another caller renewed while we queued; the cache check below serves it.
                Ok(None) => {}
                Err(e) => {
                    error!(credential = %credential, error = %escape_log(&e), "credential renewal failed");
                    failure = Some(e);
                }
            }
        }

        {
            let cache = self.cache.read().await;
            if let Some(creds) = cache.get(&key).filter(|c| !c.is_expired()) {
                return Lookup::Ready(creds.clone());
            }
        }

        // Precedence: an actionable re-auth beats a failed renewal, which beats "unknown".
        // A hard `renew()` error with no valid cache carries its cause, not `Unknown`, so
        // the caller sees the real reason instead of a spurious "env not found".
        match (reauth, failure) {
            (Some(input), _) => Lookup::ReauthRequired(input),
            (None, Some(DaemonError::ProviderRefused(cause))) => Lookup::Refused(cause),
            (None, Some(DaemonError::ConfigInvalid(cause))) => Lookup::Invalid(cause),
            (None, Some(error)) => Lookup::Unavailable(error.detail()),
            (None, None) => Lookup::Unknown,
        }
    }

    /// Refresh every credential nearing expiry, per provisioned caller. One pass per
    /// `(uid, credential)`, so envs sharing a credential do not each trigger their own
    /// refresh. The cache is partitioned by caller uid, so the warm loop must warm each
    /// provisioned caller's entries: it iterates the union of the uids with a provisioned
    /// caller root and any uid already present in the cache (an on-demand fetch can only
    /// have inserted under an authorized — hence provisioned — uid). In single-user runs
    /// this is exactly one uid, preserving the previous one-entry-per-credential behavior.
    pub async fn refresh_all(&self) {
        let uids = self.refresh_uids().await;
        for uid in uids {
            for (name, provider) in self.providers.as_ref() {
                // Re-auth-only sources have no unattended renewal; the loop leaves them alone.
                let Some(renewer) = provider.renewer() else {
                    continue;
                };
                let key = (uid, name.clone(), None);

                let due = |cached: Option<&Credentials>| match cached {
                    // Already warm: refresh as it nears expiry. Only a stated expiry can be near
                    // one, so a credential without one is never refreshed here.
                    Some(creds) => creds
                        .expires_at
                        .is_some_and(|at| at.signed_duration_since(Utc::now()).num_minutes() <= 15),
                    // Cold: pre-warm every defined credential.
                    None => self.warm_set.contains(name),
                };
                match self.renew_single_flight(&key, renewer, due).await {
                    Ok(Some(Renewed::Ready(_))) => {
                        info!(credential = %name, uid = uid, "credentials refreshed");
                    }
                    // Can't renew unattended; leave any still-valid cache entry in place
                    // and wait for an interactive login to re-seed it.
                    Ok(Some(Renewed::ReauthRequired(input))) => {
                        warn!(credential = %name, input = input.kind(), "awaiting re-authentication, skipping");
                    }
                    Ok(None) => {}
                    Err(e) => {
                        error!(credential = %name, error = %escape_log(&e), "background refresh failed");
                    }
                }
            }
        }
    }

    /// The uids the warm loop should cover: those with a provisioned caller root, plus any
    /// already present in the cache (warmed by an earlier on-demand fetch).
    async fn refresh_uids(&self) -> std::collections::HashSet<u32> {
        let mut uids: std::collections::HashSet<u32> =
            crate::config::platform::provisioned_caller_uids()
                .into_iter()
                .collect();
        let cache = self.cache.read().await;
        for (uid, _, _) in cache.keys() {
            uids.insert(*uid);
        }
        uids
    }

    pub fn spawn_refresh_task(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let store = Arc::clone(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
            // `interval` ticks at once, which would warm under the write lock the request that
            // triggered this state load is about to need. `reset` moves the first tick a full
            // period out.
            interval.reset();
            loop {
                interval.tick().await;
                store.refresh_all().await;
            }
        })
    }

    /// Seed the cache for a credential. The name is a `credentials.toml` entry, so an env
    /// must resolve to it for `get` to find what this inserts.
    #[cfg(test)]
    pub async fn inject_for_test_async(&self, uid: u32, credential: &str, creds: Credentials) {
        self.cache
            .write()
            .await
            .insert((uid, credential.to_string(), None), creds);
    }

    #[cfg(test)]
    pub fn inject_for_test(&self, uid: u32, credential: &str, creds: Credentials) {
        // Use try_write for non-async test contexts; fallback to a new runtime.
        // This is only for tests — production code uses the async path.
        if let Ok(mut cache) = self.cache.try_write() {
            cache.insert((uid, credential.to_string(), None), creds);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::credentials::CredentialSource;
    use crate::config::SsoConfig;

    /// A fixed caller uid for the store tests. The cache is partitioned by uid, so every
    /// seed/read must agree on one; production supplies the kernel-verified peer uid.
    const TEST_UID: u32 = 501;

    fn store_for(credential_names: &[&str]) -> CredentialStore {
        let credentials: CredentialSources = credential_names
            .iter()
            .map(|name| {
                (
                    name.to_string(),
                    CredentialSource::AwsIdcSso(SsoConfig {
                        start_url: "https://example.awsapps.com/start".into(),
                        sso_region: "us-east-1".into(),
                        account_id: "111111111111".into(),
                        role_name: "Developer".into(),
                        identity_type: Default::default(),
                        allowed_roles: Vec::new(),
                        remote: false,
                        callback_port: None,
                    }),
                )
            })
            .collect();

        let key = crate::encryption::generate_key().unwrap();
        let encryption = Arc::new(crate::encryption::EncryptionService::new(key).unwrap());
        CredentialStore::new(
            TEST_UID,
            &credentials,
            encryption,
            Arc::new(tokio::sync::Mutex::new(())),
            records_verified(),
        )
    }

    fn session_creds() -> Credentials {
        Credentials::session(
            "AKIAIOSFODNN7EXAMPLE".into(),
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            "FwoGZXIvYXdzEBY...".into(),
            credsd_core::credentials::expires_in_seconds(3600),
        )
    }

    /// A renewer that counts its calls and yields, so a second caller can queue behind the first.
    struct Counting(Arc<std::sync::atomic::AtomicUsize>);
    #[async_trait::async_trait]
    impl crate::providers::Renewer for Counting {
        async fn renew(&self) -> crate::error::Result<Renewed> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::task::yield_now().await;
            Ok(Renewed::Ready(session_creds()))
        }
    }
    struct CountingProvider(Counting);
    impl CredentialProvider for CountingProvider {
        fn renewer(&self) -> Option<&dyn crate::providers::Renewer> {
            Some(&self.0)
        }
        fn mode_name(&self) -> &'static str {
            "counting"
        }
    }

    /// Concurrent lookups for one credential spend one renewal: the second queues behind the
    /// first and is served the entry it cached. Without the turn lock both would renew, and the
    /// second would rotate away the refresh token the first just used.
    #[tokio::test]
    async fn concurrent_lookups_renew_once() {
        let renewals = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let provider = CountingProvider(Counting(Arc::clone(&renewals)));
        let store = store_with_provider("ra", Box::new(provider));
        let (a, b) = tokio::join!(
            store.get_credential(TEST_UID, "ra"),
            store.get_credential(TEST_UID, "ra")
        );
        assert!(a.is_ready() && b.is_ready());
        assert_eq!(renewals.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// A renewal shares its uid's bootstrap lock with `commit_bootstrap`/`profile/import`, so a
    /// renewal cannot write while one of those holds it. Without the shared lock a renewal and a
    /// staged install interleave, leaving config pointing at one provider's bytes while a
    /// different provider's material is sealed on disk.
    ///
    /// It gives up on `RENEWAL_LOCK_TIMEOUT` rather than waiting indefinitely: `get_credential`
    /// is on the serving path and a login can hold this lock for its whole interactive step, so
    /// the renewal falls through to the existing cache/reauth/failure precedence — here, with no
    /// cache to fall back on, `Unavailable`. The alternative is a caller stalled for as long as
    /// someone else's device-code entry takes.
    #[tokio::test]
    async fn renewal_defers_rather_than_writing_behind_the_bootstrap_lock() {
        let renewals = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let provider = CountingProvider(Counting(Arc::clone(&renewals)));
        let store = store_with_provider("ra", Box::new(provider));
        let held = store.bootstrap_lock.clone().lock_owned().await;

        match store.get_credential(TEST_UID, "ra").await {
            Lookup::Unavailable(cause) => assert!(cause.contains("in progress"), "{cause}"),
            Lookup::Ready(_) => panic!("renewed while the bootstrap lock was held elsewhere"),
            Lookup::ReauthRequired(_) => panic!("a deferred renewal is not a re-auth"),
            Lookup::Unknown => panic!("a deferred renewal must report its cause, not Unknown"),
            Lookup::Refused(_) | Lookup::Invalid(_) => {
                panic!("a deferred renewal is not a refusal")
            }
        }
        assert_eq!(renewals.load(std::sync::atomic::Ordering::SeqCst), 0);

        drop(held);
        let result = store.get_credential(TEST_UID, "ra").await;
        assert!(result.is_ready());
        assert_eq!(renewals.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// A renewal whose records no longer verify seals nothing, even though the state it belongs to
    /// loaded verified (drift-detection Requirement 5.8): the check runs per renewal, under the
    /// write lock, not once at load.
    #[tokio::test]
    async fn renewal_is_refused_when_the_records_no_longer_verify() {
        let renewals = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let provider = CountingProvider(Counting(Arc::clone(&renewals)));
        let mut store = store_with_provider("ra", Box::new(provider));
        let drifted = Arc::new(std::sync::atomic::AtomicBool::new(true));
        store.records_check = {
            let drifted = Arc::clone(&drifted);
            Arc::new(move |_, _| {
                if drifted.load(std::sync::atomic::Ordering::SeqCst) {
                    Err("config.toml has drifted".to_owned())
                } else {
                    Ok(())
                }
            })
        };

        match store.get_credential(TEST_UID, "ra").await {
            Lookup::Unavailable(cause) => assert!(cause.contains("not verified"), "{cause}"),
            _ => panic!("a renewal over unverified records must report why it did not run"),
        }
        store.refresh_all().await;
        assert_eq!(renewals.load(std::sync::atomic::Ordering::SeqCst), 0);

        drifted.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(store.get_credential(TEST_UID, "ra").await.is_ready());
        assert_eq!(renewals.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// A renewer that mints material naming its pair, and records how many renewals overlap.
    struct Minting {
        pair: (String, String),
        running: Arc<std::sync::atomic::AtomicUsize>,
        peak: Arc<std::sync::atomic::AtomicUsize>,
        renewals: Arc<std::sync::atomic::AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl crate::providers::Renewer for Minting {
        async fn renew(&self) -> crate::error::Result<Renewed> {
            use std::sync::atomic::Ordering::SeqCst;
            let now = self.running.fetch_add(1, SeqCst) + 1;
            self.peak.fetch_max(now, SeqCst);
            self.renewals.fetch_add(1, SeqCst);
            tokio::task::yield_now().await;
            self.running.fetch_sub(1, SeqCst);
            Ok(Renewed::Ready(Credentials::session(
                format!("{}/{}", self.pair.0, self.pair.1),
                "SK".into(),
                "TOK".into(),
                credsd_core::credentials::expires_in_seconds(3600),
            )))
        }
    }
    /// Stands in for an `aws-idc-sso` provider: a stored pair, and any other pair on request.
    struct RoleProvider {
        default: Minting,
        running: Arc<std::sync::atomic::AtomicUsize>,
        peak: Arc<std::sync::atomic::AtomicUsize>,
        renewals: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl RoleProvider {
        fn new() -> Self {
            let [running, peak, renewals] =
                std::array::from_fn(|_| Arc::new(std::sync::atomic::AtomicUsize::new(0)));
            Self {
                default: Minting {
                    pair: ("111111111111".into(), "Admin".into()),
                    running: Arc::clone(&running),
                    peak: Arc::clone(&peak),
                    renewals: Arc::clone(&renewals),
                },
                running,
                peak,
                renewals,
            }
        }
    }
    impl CredentialProvider for RoleProvider {
        fn renewer(&self) -> Option<&dyn crate::providers::Renewer> {
            Some(&self.default)
        }
        fn role_renewer<'a>(
            &'a self,
            account_id: &'a str,
            role_name: &'a str,
        ) -> Option<Box<dyn crate::providers::Renewer + 'a>> {
            Some(Box::new(Minting {
                pair: (account_id.into(), role_name.into()),
                running: Arc::clone(&self.running),
                peak: Arc::clone(&self.peak),
                renewals: Arc::clone(&self.renewals),
            }))
        }
        fn mode_name(&self) -> &'static str {
            "roles"
        }
    }

    fn access_key(lookup: Lookup) -> String {
        match lookup {
            Lookup::Ready(creds) => match creds.data {
                credsd_core::credentials::CredentialData::SessionCredentials {
                    ref access_key,
                    ..
                } => access_key.clone(),
                _ => panic!("expected session credentials"),
            },
            _ => panic!("expected Ready"),
        }
    }

    /// Each pair of one sign-in is its own cache entry, so no pair is served another's material,
    /// and the pairs renew in turn under the caller's write lock, so they never race on the shared
    /// refresh token (credential-retrieval-api Requirement 17 AC 6).
    #[tokio::test]
    async fn each_selected_role_is_cached_apart_and_renews_in_turn() {
        use std::sync::atomic::Ordering::SeqCst;
        let provider = RoleProvider::new();
        let (peak, renewals) = (Arc::clone(&provider.peak), Arc::clone(&provider.renewals));
        let store = store_with_provider("sso.acme", Box::new(provider));

        let (stored, read_only, other) = tokio::join!(
            store.get_credential(TEST_UID, "sso.acme"),
            store.get_role_credential(TEST_UID, "sso.acme", "222222222222", "ReadOnly"),
            store.get_role_credential(TEST_UID, "sso.acme", "333333333333", "ReadOnly"),
        );
        assert_eq!(access_key(stored), "111111111111/Admin");
        assert_eq!(access_key(read_only), "222222222222/ReadOnly");
        assert_eq!(access_key(other), "333333333333/ReadOnly");
        assert_eq!(peak.load(SeqCst), 1, "renewals of one sign-in overlapped");
        assert_eq!(renewals.load(SeqCst), 3);

        let again = store
            .get_role_credential(TEST_UID, "sso.acme", "222222222222", "ReadOnly")
            .await;
        assert_eq!(access_key(again), "222222222222/ReadOnly");
        assert_eq!(renewals.load(SeqCst), 3, "a cached pair renewed again");
    }

    /// A caller naming ever more pairs grows neither the turn locks, which are one per
    /// credential however many pairs it is asked for, nor the cache past what has not expired.
    #[tokio::test]
    async fn distinct_pairs_leave_one_turn_lock_and_no_expired_entries() {
        let store = store_with_provider("sso.acme", Box::new(RoleProvider::new()));
        let expired = (
            TEST_UID,
            "sso.acme".to_string(),
            Some(("999999999999".to_string(), "Old".to_string())),
        );
        let mut dead = session_creds();
        dead.expires_at = Some(chrono::Utc::now() - chrono::Duration::hours(1));
        store.cache.write().await.insert(expired.clone(), dead);

        for account in 200_000_000_000u64..200_000_000_016 {
            store
                .get_role_credential(TEST_UID, "sso.acme", &account.to_string(), "ReadOnly")
                .await;
        }
        assert_eq!(store.renew_turns.lock().unwrap().len(), 1);
        assert!(!store.cache.read().await.contains_key(&expired));
    }

    /// A source with no role choice never falls back to its stored material for a selected pair:
    /// the lookup is a miss and nothing renews.
    #[tokio::test]
    async fn a_selected_role_on_a_source_without_roles_serves_nothing() {
        let renewals = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let store = store_with_provider(
            "ra",
            Box::new(CountingProvider(Counting(Arc::clone(&renewals)))),
        );
        store
            .inject_for_test_async(TEST_UID, "ra", session_creds())
            .await;
        assert!(store
            .get_role_credential(TEST_UID, "ra", "222222222222", "ReadOnly")
            .await
            .is_unknown());
        assert_eq!(renewals.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// A re-auth-only source: no unattended renewal, so `refresher()` yields `None`. Stands in
    /// for a provider whose only path to a new credential is its (interactive) auth process.
    struct ReauthOnly;
    impl CredentialProvider for ReauthOnly {
        fn renewer(&self) -> Option<&dyn crate::providers::Renewer> {
            None
        }
        fn mode_name(&self) -> &'static str {
            "reauth-only"
        }
    }

    /// Build a store around one hand-supplied provider. `store_for` only knows how to build
    /// SSO providers from config; this reaches the private fields directly (same module) to
    /// install an arbitrary provider — the only way to exercise the re-auth-only routing.
    fn store_with_provider(
        credential: &str,
        provider: Box<dyn CredentialProvider>,
    ) -> CredentialStore {
        let mut providers: HashMap<String, Box<dyn CredentialProvider>> = HashMap::new();
        providers.insert(credential.to_string(), provider);
        let mut warm_set = std::collections::HashSet::new();
        warm_set.insert(credential.to_string());
        CredentialStore {
            cache: Arc::new(RwLock::new(HashMap::new())),
            renew_turns: std::sync::Mutex::new(HashMap::new()),
            providers: Arc::new(providers),
            warm_set: Arc::new(warm_set),
            bootstrap_lock: Arc::new(tokio::sync::Mutex::new(())),
            records_check: records_verified(),
            bounded: Arc::new(RwLock::new(HashMap::new())),
            sts_endpoint: None,
        }
    }

    /// A renewer whose unattended path is *exhausted* — has the capability but returns a
    /// re-auth challenge each call. Models SSO once its refresh token has died.
    struct Exhausted;
    #[async_trait::async_trait]
    impl crate::providers::Renewer for Exhausted {
        async fn renew(&self) -> crate::error::Result<Renewed> {
            Ok(Renewed::ReauthRequired(
                crate::providers::ReauthInput::Browser,
            ))
        }
    }
    struct ExhaustedProvider;
    impl CredentialProvider for ExhaustedProvider {
        fn renewer(&self) -> Option<&dyn crate::providers::Renewer> {
            Some(&Exhausted)
        }
        fn mode_name(&self) -> &'static str {
            "exhausted"
        }
    }

    /// A renewer that fails with an unclassified error, as `roles-anywhere` does for every
    /// failure it meets. Every provider reaches the store this way — a `renew()` returning `Err`.
    struct Failing;
    #[async_trait::async_trait]
    impl crate::providers::Renewer for Failing {
        async fn renew(&self) -> crate::error::Result<Renewed> {
            Err(crate::error::DaemonError::provider(
                "roles-anywhere 'x': API error (status 403): certificate expired",
            ))
        }
    }
    struct FailingProvider;
    impl CredentialProvider for FailingProvider {
        fn renewer(&self) -> Option<&dyn crate::providers::Renewer> {
            Some(&Failing)
        }
        fn mode_name(&self) -> &'static str {
            "failing"
        }
    }

    /// A renewer whose provider refused what it presented, which no retry changes.
    struct Refusing;
    #[async_trait::async_trait]
    impl crate::providers::Renewer for Refusing {
        async fn renew(&self) -> crate::error::Result<Renewed> {
            Err(DaemonError::provider_refused(
                "The security token included in the request is invalid",
            ))
        }
    }
    struct RefusingProvider;
    impl CredentialProvider for RefusingProvider {
        fn renewer(&self) -> Option<&dyn crate::providers::Renewer> {
            Some(&Refusing)
        }
        fn mode_name(&self) -> &'static str {
            "refusing"
        }
    }

    /// A refused renewal with no valid cache keeps its class all the way to the lookup, so the
    /// caller is told to stop rather than to retry.
    #[tokio::test]
    async fn a_refused_renewal_without_cache_is_refused_not_unavailable() {
        let store = store_with_provider("keys", Box::new(RefusingProvider));
        match store.get_credential(TEST_UID, "keys").await {
            Lookup::Refused(cause) => {
                assert!(cause.contains("security token"), "cause: {cause}");
                assert_eq!(credsd_core::error::prefixes(&cause), 0, "cause: {cause}");
            }
            _ => panic!("expected Refused"),
        }
    }

    /// A hard renewal error with no valid cache surfaces as `Unavailable(cause)` — the real
    /// reason, not a spurious `Unknown`/"env not found". This is the standardized failure
    /// channel every provider funnels through.
    #[tokio::test]
    async fn renewal_error_without_cache_is_unavailable_with_cause() {
        let store = store_with_provider("ra", Box::new(FailingProvider));
        match store.get_credential(TEST_UID, "ra").await {
            Lookup::Unavailable(cause) => {
                assert!(cause.contains("status 403"), "cause: {cause}");
                // The client adds its own prefix; the cause must not carry one too.
                assert_eq!(credsd_core::error::prefixes(&cause), 0, "cause: {cause}");
            }
            _ => panic!("expected Unavailable"),
        }
    }

    /// The background loop renews a credential nearing expiry, and only that. Under the turn lock
    /// the near-expiry test must still hold; a 60-second margin here would skip the renewal.
    #[tokio::test]
    async fn refresh_all_renews_only_a_credential_near_expiry() {
        // `refresh_all` also pre-warms every provisioned caller under the data dir; an empty
        // dir keeps the host's own callers out of the renewal count.
        let _lock = crate::server::e2e::DATA_DIR_ENV_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let _env = crate::server::e2e::EnvVarGuard::set("CREDSD_DATA_DIR", dir.path());
        let renewals = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let store = store_with_provider(
            "ra",
            Box::new(CountingProvider(Counting(Arc::clone(&renewals)))),
        );

        let fresh = Credentials::session(
            "AK".into(),
            "SK".into(),
            "TOK".into(),
            credsd_core::credentials::expires_in_seconds(3600),
        );
        store.inject_for_test_async(TEST_UID, "ra", fresh).await;
        store.refresh_all().await;
        assert_eq!(renewals.load(std::sync::atomic::Ordering::SeqCst), 0);

        let near = Credentials::session(
            "AK".into(),
            "SK".into(),
            "TOK".into(),
            credsd_core::credentials::expires_in_seconds(600),
        );
        store.inject_for_test_async(TEST_UID, "ra", near).await;
        store.refresh_all().await;
        assert_eq!(renewals.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// A renewal error does NOT override a still-valid cache — the cached credential is served,
    /// same as the re-auth case. `Unavailable` is only for when nothing valid remains.
    #[tokio::test]
    async fn renewal_error_serves_valid_cache() {
        let store = store_with_provider("ra", Box::new(FailingProvider));
        store
            .inject_for_test_async(TEST_UID, "ra", session_creds())
            .await;
        assert!(store.get_credential(TEST_UID, "ra").await.is_ready());
    }

    /// A `ReauthRequired` renewal serves a still-valid cached credential (it is not an error)
    /// but never an expired one — same rule as a failed renewal.
    #[tokio::test]
    async fn reauth_required_serves_valid_cache_but_not_expired() {
        let store = store_with_provider("sso", Box::new(ExhaustedProvider));
        store
            .inject_for_test_async(TEST_UID, "sso", session_creds())
            .await;
        assert!(store.get_credential(TEST_UID, "sso").await.is_ready());

        let expired = Credentials::session(
            "AK".into(),
            "SK".into(),
            "TOK".into(),
            Utc::now() - chrono::Duration::hours(1),
        );
        store.inject_for_test_async(TEST_UID, "sso", expired).await;
        // Exhausted renewer + no valid cache now surfaces as a re-auth challenge, not a bare miss.
        assert!(store.get_credential(TEST_UID, "sso").await.is_reauth());
    }

    /// The background loop treats `ReauthRequired` as "leave it alone" — it does not clobber a
    /// still-valid cache entry with an attempt that has no fresh credential to offer.
    #[tokio::test]
    async fn reauth_required_leaves_cache_untouched_in_background() {
        let store = store_with_provider("sso", Box::new(ExhaustedProvider));
        let creds = session_creds();
        let expires_at = creds.expires_at;
        store.inject_for_test_async(TEST_UID, "sso", creds).await;
        store.refresh_all().await;
        assert_eq!(
            store
                .cache
                .read()
                .await
                .get(&(TEST_UID, "sso".to_string(), None))
                .unwrap()
                .expires_at,
            expires_at
        );
    }

    /// A re-auth-only source with nothing cached cannot mint on demand — there is no
    /// unattended path, so a miss returns `None` rather than launching an interactive flow.
    #[tokio::test]
    async fn reauth_only_miss_returns_none() {
        let store = store_with_provider("manual", Box::new(ReauthOnly));
        assert!(store.get_credential(TEST_UID, "manual").await.is_unknown());
    }

    /// While a valid credential still sits in cache (seeded by an earlier interactive setup),
    /// a re-auth-only source serves it — the missing refresher never blocks a cache hit.
    #[tokio::test]
    async fn reauth_only_serves_valid_cached() {
        let store = store_with_provider("manual", Box::new(ReauthOnly));
        store
            .inject_for_test_async(TEST_UID, "manual", session_creds())
            .await;
        assert!(store.get_credential(TEST_UID, "manual").await.is_ready());
    }

    /// The background loop skips a re-auth-only source structurally: it never renews, so an
    /// empty cache stays empty rather than the loop attempting (and failing) to refresh.
    #[tokio::test]
    async fn reauth_only_is_skipped_by_background_refresh() {
        let store = store_with_provider("manual", Box::new(ReauthOnly));
        store.refresh_all().await;
        assert!(store.cache.read().await.is_empty());
    }

    /// A renewal that can't produce fresh creds must not serve an expired cache entry. The SSO
    /// provider has no token on disk here, so it returns `ReauthRequired`; without the expiry
    /// filter the daemon would serve the dead session instead of signalling re-auth.
    #[tokio::test]
    async fn expired_cached_creds_are_not_served_when_fetch_fails() {
        let store = store_for(&["dev"]);
        let expired = Credentials::session(
            "AK".into(),
            "SK".into(),
            "TOK".into(),
            Utc::now() - chrono::Duration::hours(1),
        );
        store.inject_for_test_async(TEST_UID, "dev", expired).await;
        assert!(store.get_credential(TEST_UID, "dev").await.is_reauth());
    }

    /// The same failing-fetch path still serves a cache entry that is stale-but-valid, so a
    /// transient provider error does not needlessly drop still-good credentials.
    #[tokio::test]
    async fn valid_cached_creds_are_served_when_fetch_fails() {
        let store = store_for(&["dev"]);
        let near = Credentials::session(
            "AK".into(),
            "SK".into(),
            "TOK".into(),
            Utc::now() + chrono::Duration::seconds(30),
        );
        store.inject_for_test_async(TEST_UID, "dev", near).await;
        assert!(store.get_credential(TEST_UID, "dev").await.is_ready());
    }

    /// Every defined credential gets a provider and is warmed, whether or not an env composes
    /// it: a credential is served by name (credential-retrieval-api Requirement 16 AC 4).
    #[tokio::test]
    async fn every_defined_credential_gets_a_provider_and_is_warm() {
        let store = store_for(&["dev", "unused"]);
        assert_eq!(store.providers.len(), 2);
        assert!(store.providers.contains_key("dev"));
        assert!(store.providers.contains_key("unused"));
        assert!(store.warm_set.contains("dev"));
        assert!(store.warm_set.contains("unused"));
    }

    /// `get_credential` resolves any defined credential by name, env-independent — the
    /// per-credential serving path `credential_process` and ad-hoc composition use. An env
    /// still resolves its default credential via `get`.
    #[tokio::test]
    async fn get_credential_resolves_any_defined_credential() {
        let store = store_for(&["dev", "adhoc"]);
        store
            .inject_for_test_async(TEST_UID, "adhoc", session_creds())
            .await;
        assert!(store.get_credential(TEST_UID, "adhoc").await.is_ready());

        store
            .inject_for_test_async(TEST_UID, "dev", session_creds())
            .await;
        assert!(store.get_credential(TEST_UID, "dev").await.is_ready());

        // An undefined credential is Unknown, not a panic.
        assert!(store.get_credential(TEST_UID, "nope").await.is_unknown());
    }

    /// `scoped-credentials` Requirement 6.2: an expired or invalid calling session is never resent.
    /// The base session is renewed once and the layers resent only with a different session.
    mod invalid_session {
        use super::*;

        struct Sequence(std::sync::Mutex<Vec<&'static str>>);
        #[async_trait::async_trait]
        impl crate::providers::Renewer for Sequence {
            async fn renew(&self) -> crate::error::Result<Renewed> {
                let mut keys = self.0.lock().unwrap_or_else(|e| e.into_inner());
                let key = if keys.len() > 1 {
                    keys.remove(0)
                } else {
                    keys[0]
                };
                Ok(Renewed::Ready(Credentials::session(
                    key.into(),
                    "secret".into(),
                    "token".into(),
                    credsd_core::credentials::expires_in_seconds(3600),
                )))
            }
        }
        struct SequenceProvider(Sequence);
        impl CredentialProvider for SequenceProvider {
            fn renewer(&self) -> Option<&dyn crate::providers::Renewer> {
                Some(&self.0)
            }
            fn mode_name(&self) -> &'static str {
                "sequence"
            }
        }
        struct NoRenewal;
        impl CredentialProvider for NoRenewal {
            fn renewer(&self) -> Option<&dyn crate::providers::Renewer> {
                None
            }
            fn mode_name(&self) -> &'static str {
                "no-renewal"
            }
        }

        fn boundary() -> PolicyDocument {
            PolicyDocument::parse(
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}"#,
            )
            .expect("valid")
        }

        const EXPIRED: &str = r#"<ErrorResponse><Error><Type>Sender</Type><Code>ExpiredToken</Code><Message>expired</Message></Error></ErrorResponse>"#;
        const SCOPED: &str = r#"<GetScopedCredentialsResponse><GetScopedCredentialsResult><Credentials><AccessKeyId>ASIABOUNDED</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials><SessionInfo><ScopedSessionId>A:a</ScopedSessionId><Arn>arn:aws:sts::1:assumed-role/D/a</Arn></SessionInfo><ScopedPoliciesCount>1</ScopedPoliciesCount></GetScopedCredentialsResult></GetScopedCredentialsResponse>"#;

        /// STS answering a call signed with `key` with `status` and `body`, `hits` times.
        async fn answer(
            server: &mut mockito::ServerGuard,
            key: &str,
            status: usize,
            body: &str,
            hits: usize,
        ) -> mockito::Mock {
            server
                .mock("POST", "/")
                .match_header(
                    "authorization",
                    mockito::Matcher::Regex(format!("Credential={key}/")),
                )
                .with_status(status)
                .with_header("content-type", "text/xml")
                .with_body(body)
                .expect(hits)
                .create_async()
                .await
        }

        fn store(
            provider: Box<dyn CredentialProvider>,
            sts: &mockito::ServerGuard,
        ) -> CredentialStore {
            store_with_provider("agent", provider).with_sts_endpoint(Some(sts.url()))
        }

        async fn serve(store: &CredentialStore) -> Scoped {
            store
                .serve_scoped(
                    TEST_UID,
                    "agent",
                    None,
                    Some(&boundary()),
                    None,
                    "us-west-2",
                )
                .await
        }

        fn served_key(scoped: &Scoped) -> String {
            match scoped {
                Scoped::Ready { creds, .. } => crate::credential_store::access_key(creds),
                Scoped::Base(_) => panic!("expected material, got a lookup outcome"),
                Scoped::Refused { error, .. } => panic!("expected material, got {error:?}"),
            }
        }

        fn is_reauth(scoped: &Scoped) -> bool {
            matches!(scoped, Scoped::Refused { error, .. } if error.failure == Failure::InvalidSession)
        }

        #[tokio::test]
        async fn a_rejected_session_is_renewed_once_and_the_new_one_served() {
            let mut sts = mockito::Server::new_async().await;
            let first = answer(&mut sts, "ASIAOLD", 400, EXPIRED, 1).await;
            let second = answer(&mut sts, "ASIANEW", 200, SCOPED, 1).await;
            let store = store(
                Box::new(SequenceProvider(Sequence(std::sync::Mutex::new(vec![
                    "ASIAOLD", "ASIANEW",
                ])))),
                &sts,
            );
            assert_eq!(served_key(&serve(&store).await), "ASIABOUNDED");
            first.assert_async().await;
            second.assert_async().await;
        }

        #[tokio::test]
        async fn a_renewal_that_returns_the_rejected_session_is_not_sent_again() {
            let mut sts = mockito::Server::new_async().await;
            let only = answer(&mut sts, "ASIASAME", 400, EXPIRED, 1).await;
            let store = store(
                Box::new(SequenceProvider(Sequence(std::sync::Mutex::new(vec![
                    "ASIASAME",
                ])))),
                &sts,
            );
            assert!(is_reauth(&serve(&store).await));
            only.assert_async().await;
        }

        #[tokio::test]
        async fn a_second_rejection_is_a_re_authentication() {
            let mut sts = mockito::Server::new_async().await;
            let first = answer(&mut sts, "ASIAOLD", 400, EXPIRED, 1).await;
            let second = answer(&mut sts, "ASIANEW", 400, EXPIRED, 1).await;
            let store = store(
                Box::new(SequenceProvider(Sequence(std::sync::Mutex::new(vec![
                    "ASIAOLD", "ASIANEW",
                ])))),
                &sts,
            );
            assert!(is_reauth(&serve(&store).await));
            first.assert_async().await;
            second.assert_async().await;
        }

        #[tokio::test]
        async fn a_source_that_cannot_renew_unattended_is_a_re_authentication() {
            let mut sts = mockito::Server::new_async().await;
            let only = answer(&mut sts, "ASIACACHED", 400, EXPIRED, 1).await;
            let store = store(Box::new(NoRenewal), &sts);
            store
                .inject_for_test_async(
                    TEST_UID,
                    "agent",
                    Credentials::session(
                        "ASIACACHED".into(),
                        "s".into(),
                        "t".into(),
                        credsd_core::credentials::expires_in_seconds(3600),
                    ),
                )
                .await;
            assert!(
                is_reauth(&serve(&store).await),
                "never CREDENTIAL_NOT_FOUND"
            );
            only.assert_async().await;
        }
    }
}
