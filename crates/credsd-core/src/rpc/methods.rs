//! The method surface: names, params, and results.
//!
//! Split from the envelope in [`super`] because the two change for different
//! reasons — the envelope is settled by Requirement 9 and the methods by
//! Requirement 10 — and because every type here is reachable as `crate::rpc::*`
//! through the re-exports in [`super`].
//!
//! Wire vocabularies are reused from the tree rather than redefined:
//! [`CredentialType`] is the kind discriminant, [`CredentialSourceType`] mirrors
//! `CredentialSource`'s tags, and [`SessionStatus`] transcribes the states
//! `credential_status` already distinguishes. A consumer that reads a manifest
//! entry and a material response must not get two names for one thing.

use std::fmt;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::PROTOCOL_VERSION;
use crate::config::credentials::validate_name;
use crate::config::{check_account_id, check_role_name};

/// The kind discriminant, reused verbatim from the credential model rather than
/// paralleled here. Re-exported so the protocol surface is readable as one thing.
pub use crate::credentials::CredentialType;

/// Every constraint `validate_name` enforces, stated without the offending value.
///
/// A name arriving in `params` is an arbitrary JSON string, so `/`, `..`, newlines,
/// control characters, and unbounded length are all reachable here for the first
/// time — the HTTP surface got path-segment filtering from the router for free, and
/// JSON params get none. `validate_name`'s own messages interpolate the name, which
/// is precisely the log-forging vector once that text lands in `RpcError::message`
/// and something logs it, so the rule is echoed and the input never is.
const NAME_RULE: &str =
    "invalid name; use letters, digits, '.', '_', or '-', max 64 characters, not starting with '.'";

fn checked<E: serde::de::Error>(field: &str, name: &str) -> Result<(), E> {
    validate_name(name).map_err(|_| E::custom(format!("{field}: {NAME_RULE}")))
}

/// Whether an access key id can be signed with: it rides in the Authorization header, and the SDK
/// signer panics on a byte a header cannot carry.
pub fn signable_key_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_graphic())
}

/// Why an access key id was refused. Never carries the id, which may hold terminal escapes.
pub const KEY_ID_RULE: &str = "access_key_id: must be non-empty printable ASCII with no spaces";

fn key_id<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let id = String::deserialize(deserializer)?;
    if !signable_key_id(&id) {
        return Err(serde::de::Error::custom(KEY_ID_RULE));
    }
    Ok(id)
}

/// An `https://` endpoint URL, checked at deserialize time.
///
/// These strings arrive from any local uid and become the daemon's outbound POST target. Two
/// things follow, and neither is the caller's to decide:
///
/// - **`https` is mandatory.** An `http://` token endpoint would carry the authorization code and
///   the PKCE verifier in cleartext, then re-POST the refresh token in cleartext on every renewal,
///   indefinitely.
/// - **No userinfo.** `https://user:pass@host/` smuggles credentials into a URL the daemon dials
///   and logs; RFC 3986 §3.2.1 deprecates the form outright.
///
/// A syntactic check, not a parse: scheme, non-empty authority, no `@`. That is all this needs to
/// decide, and it avoids taking a URL crate into the wire types for it. Reachability of the host
/// is deliberately not checked here — that is the request's job to report.
///
/// Enforced at deserialization because that is the one path every caller passes through; a second
/// entry point cannot skip it.
/// The default scope list when the field is absent, since `serde(default, deserialize_with)`
/// skips the deserializer on an absent field. Both routes to a missing `openid` — absent and
/// present-but-lacking — end at the same value.
fn default_oauth_scopes() -> Vec<String> {
    vec!["openid".to_string()]
}

/// The scope list, guaranteed to contain `openid`.
///
/// The whole federation path depends on `openid`: without it the AS may return only an opaque
/// access token, and `web_identity_token` then falls back to that — which STS rejects while
/// `bootstrap` blames `role_arn`. Field-level defaulting only fires on an absent field, so `[]`
/// and `["profile"]` used to survive; this closes both by inspecting the deserialized value.
///
/// `openid` is prepended when missing rather than appended so it is the first scope in the
/// authorize URL — some ASes treat scope order as significant.
fn ensure_openid_scope<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<String>, D::Error> {
    let mut scopes: Vec<String> = Vec::deserialize(deserializer)?;
    if !scopes.iter().any(|s| s == "openid") {
        scopes.insert(0, "openid".into());
    }
    Ok(scopes)
}

fn validate_https_url(url: &str) -> std::result::Result<(), String> {
    let parsed =
        reqwest::Url::parse(url).map_err(|e| format!("endpoint must be a valid URL: {e}"))?;
    if parsed.scheme() != "https" {
        return Err(
            "endpoint must be https; an http endpoint would send the authorization code, the \
             PKCE verifier, and every refresh token in cleartext"
                .to_string(),
        );
    }
    // Reject userinfo in both literal (@) and percent-encoded (%40) form: reqwest's WHATWG
    // parser decodes percent-encoding before exposing username/password, catching the bypass
    // that string-splitting on '@' misses.
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("endpoint must not embed userinfo (user@host or user:pass@host)".to_string());
    }
    if parsed.host().is_none() {
        return Err("endpoint must name a host".to_string());
    }
    Ok(())
}

fn https_endpoint<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    use serde::de::Error;
    let raw = String::deserialize(deserializer)?;
    validate_https_url(&raw).map_err(D::Error::custom)?;
    Ok(raw)
}

fn https_endpoint_opt<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    use serde::de::Error;
    let Some(raw) = Option::<String>::deserialize(deserializer)? else {
        return Ok(None);
    };
    validate_https_url(&raw).map_err(D::Error::custom)?;
    Ok(Some(raw))
}

fn profile_name<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let name = String::deserialize(deserializer)?;
    checked("environment", &name)?;
    Ok(name)
}

fn optional_profile_name<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    let name = Option::<String>::deserialize(deserializer)?;
    if let Some(name) = name.as_deref() {
        checked("environment", name)?;
    }
    Ok(name)
}

fn credential_name<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let name = String::deserialize(deserializer)?;
    checked("credential", &name)?;
    Ok(name)
}

fn optional_credential_name<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    let name = Option::<String>::deserialize(deserializer)?;
    if let Some(name) = name.as_deref() {
        checked("credential", name)?;
    }
    Ok(name)
}

/// Identity Center's own shapes, the same rules as a stored `RolePair`, so a malformed pair fails
/// here and never reaches the provider or a log. Like `NAME_RULE`, the message states the rule
/// and never the value.
fn optional_account_id<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    optional_checked(deserializer, check_account_id)
}

fn account_id<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let value = String::deserialize(deserializer)?;
    check_account_id(&value).map_err(serde::de::Error::custom)?;
    Ok(value)
}

fn optional_role_name<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    optional_checked(deserializer, check_role_name)
}

fn optional_checked<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
    check: fn(&str) -> Result<(), &'static str>,
) -> Result<Option<String>, D::Error> {
    let value = Option::<String>::deserialize(deserializer)?;
    if let Some(v) = value.as_deref() {
        check(v).map_err(serde::de::Error::custom)?;
    }
    Ok(value)
}

/// Atomic retrieval: material for exactly one credential, or a failure. Never a
/// default, a sibling, or a profile-shaped result.
///
/// Material-bearing, so this method is reachable over the Unix socket only. It
/// must never appear in an MCP `tools/list`, under any configuration — a
/// credential in a model's context is a credential in a transcript. The same
/// holds for [`METHOD_ENVIRONMENT_CREDENTIALS`].
pub const METHOD_CREDENTIAL_GET: &str = "credential/get";

/// Aggregate retrieval: every credential an environment composes, satisfied wholly or not
/// at all. The caller names the environment and *not* the membership; see
/// [`GetBatchParams`] for why that is the load-bearing part. Renamed from
/// `credential/get_batch` because its subject is an environment.
pub const METHOD_ENVIRONMENT_CREDENTIALS: &str = "environment/credentials";

/// Enumeration: what credentials exist, what kind each is, and whether it has a
/// live session. Carries no material, so this is the one retrieval-adjacent method
/// a model-facing carrier may expose — and Requirement 13 AC 4 caps it at exactly
/// that, which is why it is not also the manifest.
pub const METHOD_CREDENTIAL_LIST: &str = "credential/list";

/// Manifest: one profile's credentials plus the inputs a projection needs.
///
/// A separate method from [`METHOD_CREDENTIAL_LIST`] rather than a wider result on
/// it. Requirement 6 AC 3 obliges the manifest to carry every datum a projection
/// needs; Requirement 13 AC 4 caps the model-facing enumeration at a credential's
/// name, kind, and status and *nothing more*. One method cannot satisfy both, and
/// varying the field set by carrier is prohibited outright — Requirement 13 AC 6
/// permits carrier-specific exposure and forbids carrier-specific semantics. So the
/// subject decides: region and the SDK/CLI knobs are properties of a profile, and
/// live on the profile-subject method. Unix socket only.
pub const METHOD_PROFILE_DESCRIBE: &str = "environment/describe";

/// Protocol handshake. Carries the version identifier a shim compares against
/// its own; see [`HealthResult`].
pub const METHOD_SYSTEM_HEALTH: &str = "system/health";
/// MCP-compatible notification method for streaming progress (device-code flow, polling steps).
/// Daemon sends these as JSON-RPC notifications (no `id`) during long-running bootstrap/login.
pub const NOTIFICATION_PROGRESS: &str = "notifications/progress";

/// Params for [`METHOD_CREDENTIAL_GET`].
///
/// `credential` alone is a credential-addressed request: served from the credential under its
/// own restrictions, whatever environments do or do not compose it. `environment` narrows: with
/// it, the environment must compose the credential (or, without `credential`, supplies the first
/// entry of its list), and a miss is `ENVIRONMENT_NOT_FOUND` rather than `CREDENTIAL_NOT_FOUND`.
/// See `credential-retrieval-api` Requirement 10 AC 6-12.
///
/// Unknown members are rejected rather than ignored: silently dropping a
/// misspelled `claim` would *reduce* restriction, so the strict reading is the
/// fail-closed one.
///
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetParams {
    /// Absent makes the request credential-addressed (Requirement 10 AC 6).
    #[serde(
        default,
        deserialize_with = "optional_profile_name",
        skip_serializing_if = "Option::is_none"
    )]
    pub environment: Option<String>,
    /// Absent means the credential the profile is configured with. It never
    /// widens to a default or a sibling of the requested one.
    #[serde(
        default,
        deserialize_with = "optional_credential_name",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential: Option<String>,
    /// With `role_name`, the Identity Center account an `aws-idc-sso` credential's sign-in mints
    /// for, in place of its stored one (Requirement 17). Both or neither.
    #[serde(
        default,
        deserialize_with = "optional_account_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub account_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "optional_role_name",
        skip_serializing_if = "Option::is_none"
    )]
    pub role_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<Scope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<Claim>,
    /// Caller-supplied correlation id, opaque to the daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

/// A caller-supplied session policy, which can only ever narrow: one IAM policy document's text,
/// as the caller read it (`scoped-credentials` Requirement 1.1).
///
/// A string, not an object, so the daemon checks the text the user wrote. A client's JSON parser
/// keeps one of two repeated keys, so by the time an object reached the daemon the duplicate-key
/// refusal could no longer fire. Any other JSON type fails as invalid params. The daemon parses it
/// with [`crate::policy::PolicyDocument::parse`].
///
/// Its absence means *boundary-scoped*, never *unscoped*. There is deliberately no parameter that
/// broadens, replaces, or suppresses a boundary, and a malformed scope must fail the retrieval
/// rather than fall back to unscoped material.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Scope(pub String);

/// A scope document may name resources that are themselves sensitive, and the
/// audit trail is required to record a digest of it rather than the document. A
/// derived `Debug` on the enclosing params would defeat that with one log line.
impl fmt::Debug for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Scope(<policy>)")
    }
}

/// A caller's self-reported identity claim.
///
/// One variant, and no boolean: the *presence* of `claim` is the assertion and
/// its absence means unstated. There is deliberately no way to say "I am not an
/// agent" — the claim may only ever add restriction, so a caller cannot talk
/// itself out of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Claim {
    Agentic,
    /// A claim not recognised by this version — ignored.
    #[serde(other)]
    Unknown,
}

/// Params for [`METHOD_ENVIRONMENT_CREDENTIALS`]: a profile, and nothing that names
/// membership.
///
/// The absence of a `requests` list is the design. A caller-composed set would be
/// a third retrieval subject, and it would hollow out the all-or-none guarantee:
/// failing a caller-chosen batch atomically is not enforcing any property *of the
/// aggregate*, because the aggregate would not exist as a daemon-side concept.
/// Membership is credsd's to determine, so the invariant is credsd's to enforce.
///
/// This shape deliberately overlaps [`GetParams`] on `{ profile }`. The two
/// operations are distinguished by method name and result type, not by params
/// shape, and they stay distinct even for a profile reaching exactly one
/// credential — which is every profile today. `deny_unknown_fields` is what keeps
/// a caller from smuggling membership in as `credential` or `requests`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetBatchParams {
    #[serde(deserialize_with = "profile_name")]
    pub environment: String,
    /// Applies to every credential in the aggregate; there is no per-element
    /// scope, because there is no per-element request to carry one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<Scope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<Claim>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

/// Params for [`METHOD_CREDENTIAL_LIST`]. Every field is optional, so `{}` is a
/// valid request; the object exists so filters can be added without changing the
/// method's shape.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListParams {
    /// Restricts the list to one environment's credentials. Absent means every credential.
    #[serde(
        default,
        deserialize_with = "optional_profile_name",
        skip_serializing_if = "Option::is_none"
    )]
    pub environment: Option<String>,
    /// Keeps only rows carrying every pair; a `null` value requires the key alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<crate::tags::TagFilter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

/// Result of [`METHOD_CREDENTIAL_LIST`]: enumeration, capped by Requirement 13 AC 4.
///
/// One entry per credential the caller holds, whether or not an environment composes it
/// (Requirement 16 AC 4). With an `environment` filter, the entries are that environment's
/// credentials, each naming it. `default` stays omitted.
///
/// This type MUST NOT grow toward [`ProfileManifest`]. Requirement 11 AC 2 makes any
/// field it gains permanent, and AC 4 binds it on the model-facing carrier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListResult {
    pub credentials: Vec<CredentialSummary>,
}

/// One credential as a model may see it: where to ask for it, what it is, and
/// whether it would work right now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialSummary {
    /// The environment the row was listed under, present only when the request filtered by one.
    /// A credential is listed once whether or not an environment composes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    pub credential: String,
    pub kind: CredentialType,
    /// Defaulted on decode, as `tags` is, so a newer client still lists from an older daemon.
    #[serde(default)]
    pub source: CredentialSourceType,
    pub status: SessionStatus,
    /// The credential's full tag set, `{}` when it has none, so a row's shape does not depend on
    /// its content.
    #[serde(default)]
    pub tags: crate::tags::Tags,
}

/// What one `aws-idc-sso` sign-in holds, account by account.
///
/// No Material, but it names every account one person is assigned in, which is the
/// organisation's topology rather than anything that helps a model name a credential — so, like
/// [`METHOD_CREDENTIAL_ROLES`], it is Unix socket only and never a model-facing carrier
/// (Requirement 13 AC 2).
pub const METHOD_CREDENTIAL_ACCOUNTS: &str = "credential/accounts";

/// What one `aws-idc-sso` sign-in holds in one account.
///
/// Its own method rather than [`METHOD_CREDENTIAL_ACCOUNTS`] with an optional `account_id`:
/// listing the accounts and listing one account's roles are two operations, and a method that
/// reads its params to decide which it is performing is the overloading Requirement 10 AC 1
/// prohibits.
pub const METHOD_CREDENTIAL_ROLES: &str = "credential/roles";

/// Params for [`METHOD_CREDENTIAL_ACCOUNTS`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountsParams {
    #[serde(deserialize_with = "credential_name")]
    pub credential: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

/// Params for [`METHOD_CREDENTIAL_ROLES`]. `account_id` is required and checked here, so no
/// request can present half a pair (Requirement 17 AC 13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolesParams {
    #[serde(deserialize_with = "credential_name")]
    pub credential: String,
    #[serde(deserialize_with = "account_id")]
    pub account_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

/// Result of [`METHOD_CREDENTIAL_ACCOUNTS`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountsResult {
    pub credential: String,
    pub accounts: Vec<AccountEntry>,
}

/// One account the sign-in holds. `servable` is whether the credential would serve a pair in this
/// account under Requirement 17 AC 10 — its stored pair, or an `allowed_roles` pair, names the
/// account — so a client learns that a pair needs an approval before it offers that pair to a
/// user, rather than from the first `ROLE_NOT_ALLOWED`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountEntry {
    pub id: String,
    pub name: String,
    pub email: String,
    pub servable: bool,
}

/// Result of [`METHOD_CREDENTIAL_ROLES`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolesResult {
    pub credential: String,
    pub account_id: String,
    pub roles: Vec<RoleEntry>,
}

/// One role the sign-in holds in the account asked about, with [`AccountEntry::servable`]'s
/// meaning read over the pair itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleEntry {
    pub name: String,
    pub servable: bool,
}

/// Params for [`METHOD_PROFILE_DESCRIBE`]: exactly one profile, required.
///
/// No "all profiles" form. The manifest is the input to building one environment,
/// and a caller that has not yet chosen a profile is enumerating, which is
/// [`METHOD_CREDENTIAL_LIST`]'s job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DescribeParams {
    #[serde(deserialize_with = "profile_name")]
    pub environment: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

/// Result of [`METHOD_PROFILE_DESCRIBE`]: the manifest. Contains no material and no
/// value that would be secret if logged.
///
/// Returned directly rather than wrapped in a single-field result type — there is
/// one profile per call and nothing to put beside it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileManifest {
    pub environment: String,
    /// A `Vec` even though a profile names exactly one credential today: the shape
    /// has to stay well-formed if that becomes several, and a scalar field could not.
    pub credentials: Vec<CredentialEntry>,
    pub projection: Projection,
}

/// The profile-level inputs a projection needs, so that a shim building an
/// environment never parses `config.toml`.
///
/// The SDK and CLI settings are the config types themselves, not a parallel wire
/// copy of their ~20 optional fields. That is the point: Requirement 6 AC 3 says if
/// a projection needs a datum the manifest carries it, and a hand-transcribed copy
/// is exactly how a datum goes missing when one of them gains a field. Their field
/// names are already this protocol's casing, and neither type holds a secret.
///
/// `identity_type` is deliberately absent. It is an authorization input rather than
/// a projection one, and returning it would tell a caller how it is about to be
/// classified.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Projection {
    /// The env's per-credential projection declarations, so a client resolves the same set the
    /// daemon would without reading `config.toml` (retrieval spec Req 6 AC 3).
    ///
    /// Carries each declaration's address as well as its type, for the same reason the config map
    /// does: a client that received only the type could not reproduce the daemon's resolution, which
    /// is the one property this field exists to provide.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub projections: std::collections::BTreeMap<String, crate::projection::ProjectionDecl>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdk: Option<crate::config::SdkSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli: Option<crate::config::CliSettings>,
}

/// The daemon's projection of an env it loaded. Paired with the inverse below so the field
/// list is written once: a projection input added to [`crate::config::EnvConfig`] and not
/// carried here is a datum that silently goes missing from every client-side materialization
/// (Req 6 AC 3).
impl From<&crate::config::EnvConfig> for Projection {
    fn from(env: &crate::config::EnvConfig) -> Self {
        Self {
            projections: env.projections.clone(),
            region: env.region.clone(),
            sdk: env.sdk.clone(),
            cli: env.cli.clone(),
        }
    }
}

/// A client's reconstruction of the env behind a manifest, for the renderers that take an
/// `EnvConfig`. Only the projection fields are recoverable — `credentials` and `identity_type`
/// are deliberately not on the wire (the credential list arrives as
/// [`ProfileManifest::credentials`]; `identity_type` is an authorization input the daemon does
/// not disclose), so they stay at their defaults.
impl From<&Projection> for crate::config::EnvConfig {
    fn from(p: &Projection) -> Self {
        Self {
            projections: p.projections.clone(),
            region: p.region.clone(),
            sdk: p.sdk.clone(),
            cli: p.cli.clone(),
            ..Self::default()
        }
    }
}

/// One credential as seen without asking for it: what it is, where it comes from,
/// whether it currently has a session, and whether it is the profile's default.
///
/// Status is reported here even where a material-bearing response would withhold
/// it, which is the point of the manifest: a shim can tell the user *which* login
/// is missing without first provoking a failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialEntry {
    pub credential: String,
    pub kind: CredentialType,
    pub source: CredentialSourceType,
    /// The environment variable a token-form credential is exported as, when it named one other
    /// than the default. Present so a client can materialize an env-var credential straight from
    /// this manifest without reading `credentials.toml` (retrieval spec Req 6 AC 3). Absent for
    /// AWS-profile credentials and for token credentials using the derived name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_var: Option<String>,
    /// The projection this credential declares for itself, when it declares one. The lowest of
    /// the three association levels: an env's declaration overrides it, and an invocation's
    /// overrides both.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projection: Option<crate::projection::ProjectionType>,
    pub status: SessionStatus,
    /// The one credential a projection may place in the ambient credential slot,
    /// which holds exactly one. Under the shipped 1:1 cardinality a profile's
    /// sole credential is its default, so this is always `true` today; it exists
    /// so the field is present before M:N makes it interesting. Always emitted,
    /// so absence is never read as `false`.
    pub default: bool,
}

/// Where a credential comes from, as a discriminant only.
///
/// Mirrors `CredentialSource`'s tags rather than embedding it: the manifest needs
/// the source *type*, not the source's configuration, which holds account ids and
/// role names. `Unsupported` mirrors that type's `#[serde(other)]` catch-all, so a
/// source type this build has no provider for still lists rather than breaking the
/// manifest — and so a consumer reading a newer daemon's manifest degrades to
/// "something I don't handle" instead of failing to parse.
///
/// snake_case, not the kebab-case `CredentialSource` uses. That type's tags are
/// spelled for `credentials.toml`, a file a shim never reads — which is the whole
/// point of Requirement 6 AC 3 — so inheriting its spelling would buy no
/// compatibility while splitting the casing of a single wire protocol.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialSourceType {
    AwsIdcSso,
    AwsIamUser,
    /// An X.509 certificate exchanged for credentials via IAM Roles Anywhere.
    /// Added after the initial port: `CredentialSource` grew a third supported
    /// variant, and `#[serde(other)]` covers deserialization only, so without an
    /// explicit variant a fully-supported source would have no serialize path and
    /// would report as `Unsupported`.
    AwsRolesAnywhere,
    /// An OAuth2 login federated to AWS credentials via `AssumeRoleWithWebIdentity`.
    #[serde(rename = "aws_web_identity")]
    AwsWebIdentity,
    /// An AWS Sign-In login (`aws login`) federated straight to AWS credentials.
    AwsLogin,
    /// A bearer JWT served as the credential itself, for an API that is not AWS.
    Jwt,
    /// An OAuth 2.0 client-credentials (2LO) token endpoint. No provider yet; the variant
    /// exists so `CredentialSource::Oauth` has a serialize path and does not fall through to
    /// `Unsupported` on the wire.
    Oauth,
    /// An OAuth 2.0 JWT Bearer grant (RFC 7523). No provider yet; the variant exists so
    /// `CredentialSource::JwtBearer` has a serialize path and does not fall through to
    /// `Unsupported` on the wire.
    JwtBearer,
    /// A pre-issued opaque secret served verbatim, for an API that is not AWS. Carries no
    /// issuer-stated lifetime, so its `expires_at` is whatever the user declared, or `null`.
    StaticSecret,
    #[default]
    #[serde(other)]
    Unsupported,
}

impl CredentialSourceType {
    /// The human-facing spelling of this source type, as `creds list`'s MODE column and
    /// diagnostics use it.
    ///
    /// Kebab-case, matching `credentials.toml`'s tags rather than this protocol's snake_case
    /// wire spelling: it is what an operator already reads in that file and in the docs, and
    /// `CredentialSource::type_name` delegates here so the two cannot drift.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AwsIdcSso => "aws-idc-sso",
            Self::AwsIamUser => "aws-iam-user",
            Self::AwsRolesAnywhere => "aws-roles-anywhere",
            Self::AwsWebIdentity => "aws-web-identity",
            Self::AwsLogin => "aws-login",
            Self::Jwt => "jwt",
            Self::Oauth => "oauth",
            Self::JwtBearer => "jwt-bearer",
            Self::StaticSecret => "static-secret",
            Self::Unsupported => "unsupported",
        }
    }
}

/// Whether a credential currently has a usable session, and if not, why not.
///
/// A transcription of the states `crate::credential_status` already distinguishes,
/// not a new vocabulary — deliberately including the ones that look redundant.
/// `Corrupt`, `Unreadable`, and `DecryptFailed` are three different operator
/// actions, and `Unknown` means the daemon could not look rather than that it
/// looked and found nothing. Collapsing any of them is the choice that would be
/// permanent under an additive-only code rule, so none are collapsed.
///
/// snake_case to match the rest of this protocol; `credential_status` returns prose,
/// so there is no existing wire spelling to inherit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Active,
    /// Live, but inside the refresh window a shim should not start long work in.
    Expiring,
    Expired,
    /// Never logged in, or the token was removed.
    NoSession,
    /// A token is present but not parseable — its expiry cannot be read.
    Corrupt,
    Unreadable,
    DecryptFailed,
    /// Encryption is unavailable, so the token could not be examined at all. Not
    /// the same as `NoSession`: nothing was ruled out.
    Unknown,
    /// The IdP rejected the refresh token, so the login cannot renew itself: the user must sign in
    /// again. Distinct from `Expired`, which says the session lapsed and can still be renewed.
    SignInRequired,
}

impl SessionStatus {
    /// The operator-facing spelling, as `creds list`'s STATUS column prints it. The wire
    /// spelling with the underscore turned back into a space — one mapping, so a variant
    /// cannot be added without a display for it.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Expiring => "expiring",
            Self::Expired => "expired",
            Self::NoSession => "no session",
            Self::Corrupt => "corrupt",
            Self::Unreadable => "unreadable",
            Self::DecryptFailed => "decrypt failed",
            Self::Unknown => "unknown",
            Self::SignInRequired => "sign in required",
        }
    }
}

/// Material for one credential, naming which credential it is.
///
/// One type serves both the atomic result and the elements of an aggregate. Self-
/// describing entries are required for the aggregate, where the caller supplied
/// no list and so has no index to match against; on the atomic call the echo is
/// what tells a caller which credential `GetParams::credential: None` resolved to.
/// A consumer therefore writes one parser, not two.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CredentialResult {
    #[zeroize(skip)]
    pub credential: String,
    pub material: Material,
    /// RFC 3339 and absolute, or `null` for a credential with no issuer-stated
    /// lifetime. A relative lifetime would let a consumer's clock skew silently
    /// extend the credential's life, so it stays prohibited; `null` says "never
    /// expires", which is a different claim from "expires in N seconds".
    ///
    /// Serialized without `skip_serializing_if` on purpose: the wire contract is an
    /// explicit `null`, not an absent field, so a consumer can distinguish
    /// "no expiry" from "this daemon did not tell me".
    ///
    /// Not secret, so it is left out of the zeroizing set.
    #[zeroize(skip)]
    pub expires_at: Option<DateTime<Utc>>,
    #[zeroize(skip)]
    pub provenance: Provenance,
}

/// Whether the material in a response is shared or was minted for this request.
///
/// A consumer needs this to decide whether caching locally is even meaningful: a
/// shared session is reusable across profiles that name the same credential,
/// while a scoped session generally is not. Nothing in the API requires a
/// consumer to cache — this only tells it whether it may.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provenance {
    CachedShared,
    MintedForRequest,
    /// A provenance category not recognised by this version.
    #[serde(other)]
    Unknown,
}

/// Result of [`METHOD_ENVIRONMENT_CREDENTIALS`]: every credential the profile names.
///
/// There is no per-element status and no partial-success flag, by construction: a
/// batch either yields every credential or returns one error and no material at
/// all. A caller cannot opt out by reading past a failed element, because there is
/// no element-level result to read. A partial answer would produce an environment
/// that presents as configured and fails later, and naming which element failed
/// would turn a denial into a discovery primitive.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct GetBatchResult {
    pub credentials: Vec<CredentialResult>,
}

/// Secret material handed to the caller.
///
/// Internally tagged on `type`, never `untagged`: untagged picks a variant by
/// field shape, so a subset/superset payload can parse as the wrong kind and an
/// unknown variant yields an opaque error. For a secret-bearing type that is
/// fail-open. The tag fails closed, naming the variant it did not recognize.
///
/// The tag *values* are [`CredentialType`]'s wire strings, not a parallel set, so
/// the kind a manifest reports and the kind a material response carries are the
/// same string. That tag is also the explicit kind discriminant on the response —
/// a consumer never infers kind from which fields are present.
///
/// Field names follow the consumer's vocabulary (`AWS_ACCESS_KEY_ID` and the
/// `credential_process` schema), which is why they are not spelled the way
/// `CredentialData`'s equivalents are. The kind vocabulary is shared; the field
/// vocabulary belongs to whoever reads the fields.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Material {
    SessionCredentials {
        access_key_id: String,
        secret_access_key: String,
        session_token: String,
    },
    /// A bearer token for a non-AWS API. `token_type` is the OAuth2 `token_type` the issuer
    /// returned (`Bearer` for everything credsd obtains today) rather than an assumption the
    /// consumer makes: it is what belongs in the `Authorization` header before the token, and a
    /// DPoP-bound token is spelled `DPoP` there.
    AccessToken {
        token: String,
        #[zeroize(skip)]
        token_type: String,
    },
}

/// Hand-written so no secret can reach a log through `{:?}`, directly or via a
/// `Debug` of any struct that contains this one.
impl fmt::Debug for Material {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SessionCredentials { .. } => f.write_str("SessionCredentials(<redacted>)"),
            Self::AccessToken { .. } => f.write_str("AccessToken(<redacted>)"),
        }
    }
}

/// Result of [`METHOD_SYSTEM_HEALTH`]. The method takes no params.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResult {
    /// The contract. This is the only field a consumer may branch on: a consumer
    /// cannot assume the daemon it reached is the binary it shipped with, so the
    /// protocol revision must be asked for explicitly and never inferred from
    /// `version`. Additive changes — a new credential kind, a new domain code, a
    /// new manifest field — do not increment it; removing a field, repurposing a
    /// code, or changing a default does.
    pub protocol: u32,
    /// Informational only: the daemon binary's version, for logs and bug reports.
    pub version: String,
}

impl Default for HealthResult {
    fn default() -> Self {
        Self {
            protocol: PROTOCOL_VERSION,
            version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Mutation methods (UDS only; extend the retrieval surface with config/credential writes)
// ──────────────────────────────────────────────────────────────────────────────

/// Set a single config key on an env. Daemon-side, caller-scoped.
pub const METHOD_CONFIG_SET: &str = "config/set";
/// Get a single config key from an env. Daemon-side, caller-scoped.
pub const METHOD_CONFIG_GET: &str = "config/get";
/// Remove a single config key from an env. Daemon-side, caller-scoped.
pub const METHOD_CONFIG_UNSET: &str = "config/unset";
/// Remove a credential (source + encrypted material). Daemon-side, caller-scoped.
pub const METHOD_CREDENTIAL_REMOVE: &str = "credential/remove";
/// Sign a credential out: delete its sealed session, keep its entry. Daemon-side, caller-scoped.
pub const METHOD_CREDENTIAL_LOGOUT: &str = "credential/logout";
/// Remove an env. Daemon-side, caller-scoped.
pub const METHOD_ENV_REMOVE: &str = "environment/remove";
/// Edit a credential's tags. Daemon-side, caller-scoped.
pub const METHOD_CREDENTIAL_TAG: &str = "credential/tag";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigSetParams {
    #[serde(deserialize_with = "profile_name")]
    pub environment: String,
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigGetParams {
    #[serde(deserialize_with = "profile_name")]
    pub environment: String,
    pub key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigGetResult {
    pub value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigUnsetParams {
    #[serde(deserialize_with = "profile_name")]
    pub environment: String,
    pub key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialRemoveParams {
    #[serde(deserialize_with = "profile_name")]
    pub credential: String,
}

/// Params for [`METHOD_CREDENTIAL_LOGOUT`]: the same shape as a removal.
pub type CredentialLogoutParams = CredentialRemoveParams;

/// Result of [`METHOD_CREDENTIAL_LOGOUT`]. A logout that returns one has deleted the local session,
/// if there was one; `provider` says what happened at the identity provider. Build it with
/// [`LogoutResult::from`], which derives `signed_out`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogoutResult {
    /// False only for [`ProviderLogout::None`]: there was no session to end.
    pub signed_out: bool,
    #[serde(flatten)]
    pub provider: ProviderLogout,
}

/// What a logout did at the identity provider, on the wire as `provider`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum ProviderLogout {
    /// SSO accepted `Logout`, ending the sign-in there too.
    Ended,
    /// SSO refused the access token or the refresh before it as invalid or expired: no sealed
    /// token works at SSO, but the access-portal session may still be live.
    TokenRejected,
    /// The sign-in has no session at a provider to end (aws-login, aws-web-identity), or no
    /// sealed SSO token was left to end it with.
    LocalOnly,
    /// SSO refused the refresh or `Logout` for another reason, did not answer in time, or the
    /// sealed token could not be read:
    /// the session may stay live at the provider until it expires.
    Failed {
        /// The credential's SSO start URL, the portal's sign-in page, where the user can sign out
        /// of the SSO session. Not itself a sign-out action.
        start_url: String,
        /// When the newest access token SSO issued expires, the sealed one or one refreshed for
        /// the logout, from the OIDC `expires_in`; the SSO session may
        /// last longer. Absent when the token could not be read.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        access_token_expires_at: Option<String>,
    },
    /// There was no session to delete, and nothing was sent.
    None,
}

impl From<ProviderLogout> for LogoutResult {
    fn from(provider: ProviderLogout) -> Self {
        Self {
            signed_out: provider != ProviderLogout::None,
            provider,
        }
    }
}

/// Params for [`METHOD_CREDENTIAL_TAG`]: `set` is applied, then `unset` removed, in one write.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialTagParams {
    #[serde(deserialize_with = "credential_name")]
    pub credential: String,
    #[serde(default, skip_serializing_if = "crate::tags::Tags::is_empty")]
    pub set: crate::tags::Tags,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unset: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvRemoveParams {
    #[serde(deserialize_with = "profile_name")]
    pub environment: String,
}

/// Set a credential's boundary policy (`scoped-credentials` Requirement 3). Ungated for a first
/// boundary; replacing a different one is gated. Daemon-side, caller-scoped.
pub const METHOD_BOUNDARY_SET: &str = "boundary/set";
/// Remove a credential's boundary policy. Gated when there is one.
pub const METHOD_BOUNDARY_UNSET: &str = "boundary/unset";
/// Read a credential's boundary policy and its digest. Never gated.
pub const METHOD_BOUNDARY_GET: &str = "boundary/get";

/// Params for [`METHOD_BOUNDARY_SET`]. `policy` is the document's text, as `scope` is, so the
/// daemon checks what the user wrote (Requirement 1.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundarySetParams {
    #[serde(deserialize_with = "credential_name")]
    pub credential: String,
    pub policy: Scope,
}

/// Params for [`METHOD_BOUNDARY_UNSET`] and [`METHOD_BOUNDARY_GET`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundaryParams {
    #[serde(deserialize_with = "credential_name")]
    pub credential: String,
}

/// Result of [`METHOD_BOUNDARY_SET`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundarySetResult {
    pub credential: String,
    pub digest: String,
    /// False when nothing was written: the policy equals the current one (Requirement 3.2).
    pub changed: bool,
    /// Whether AWS accepted the policy as a trial layer. False when there was no base session to
    /// try it on, so it is checked on the next fetch (Requirement 3.5).
    pub verified: bool,
    /// Whether the boundary itself allows `sts:GetScopedCredentials`, so a requested scope and a
    /// consumer's own layer can narrow further; `None` when that was not verified
    /// (Requirement 3.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allows_further_scoping: Option<bool>,
}

/// Result of [`METHOD_BOUNDARY_UNSET`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundaryUnsetResult {
    pub credential: String,
    /// False when there was no boundary to remove.
    pub removed: bool,
}

/// Result of [`METHOD_BOUNDARY_GET`]: the document indented, with keys sorted, and its digest;
/// both `null` when the credential has none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundaryGetResult {
    pub credential: String,
    pub policy: Option<String>,
    pub digest: Option<String>,
}

/// Unit result: the method succeeded, nothing to return.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OkResult {}

/// `credential/bootstrap`'s result. Empty for most providers; an `aws-login` bootstrap names the
/// credential it saved and who signed in (`aws-login-identity` Requirements 1.4 and 4.4), and
/// never a token. An `aws-idc-sso` bootstrap names the account and role its sign-in is stored
/// with, whatever resolved them (`credential-retrieval-api` Requirement 17 AC 12).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BootstrapResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<crate::providers::aws_login::Identity>,
    /// What became of the boundary the request named, when it named one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boundary: Option<BoundarySetResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_name: Option<String>,
}

// ──────────────────────────────────────────────────────────────────────────────
// Import (UDS only; non-streaming batch seal of discovered static-key profiles)
// ──────────────────────────────────────────────────────────────────────────────

/// Import one credential holding a long-term key pair, as an `iam-user` credential.
///
/// Non-streaming: the client parses the AWS shared-credentials file (which the scoped daemon
/// user cannot read) and sends one call per discovered profile; the daemon seals the key pair
/// and writes the credential only, no environment. Additive — a name that already exists is
/// skipped, never clobbered.
pub const METHOD_CREDENTIAL_IMPORT: &str = "credential/import";

/// Params for [`METHOD_CREDENTIAL_IMPORT`]: one credential's fields, flat, and a dry-run flag.
///
/// No `Zeroize` derive on the struct itself: [`ImportProfile`] is `ZeroizeOnDrop`, so the secret
/// scrubs when it drops. The name is NOT validated at deserialize time — an invalid name is a
/// *skip* (Req 2.4), not a params error, so it must survive decoding.
#[derive(Debug, Serialize, Deserialize)]
pub struct ImportParams {
    #[serde(flatten)]
    pub profile: ImportProfile,
    #[serde(default)]
    pub dry_run: bool,
}

/// One discovered profile carrying its long-term key pair. Reuses [`ProviderParamsIamUser`]'s
/// zeroizing conventions: the secret is zeroized on drop and redacted from `Debug` (Req 6.1).
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ImportProfile {
    /// The credential to create, named after the discovered profile.
    #[zeroize(skip)]
    #[serde(rename = "credential")]
    pub name: String,
    /// Checked by [`crate::import::decide`], not at decode: an unsignable one skips its profile.
    #[zeroize(skip)]
    pub access_key_id: String,
    /// The long-term secret access key. MUST NOT appear in logs or Debug output.
    pub secret_access_key: String,
    #[zeroize(skip)]
    pub region: String,
    /// `"human"`, `"automation"`, or `"agent"`. Absent means `"human"`, and not the tier a
    /// credential already has: import skips a name that has an entry, so there is never one to
    /// keep.
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_type: Option<String>,
}

impl fmt::Debug for ImportProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportProfile")
            .field("name", &self.name)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"<redacted>")
            .field("region", &self.region)
            .field("identity_type", &self.identity_type)
            .finish()
    }
}

/// Result of [`METHOD_CREDENTIAL_IMPORT`]: the credential's outcome, so the client can print the
/// summary without re-deciding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportOutcome {
    #[serde(rename = "credential")]
    pub name: String,
    pub status: ImportStatus,
    /// Present for a skip; names why (already exists, invalid name). Never carries secret material.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// What happened (or would happen) to one profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportStatus {
    Imported,
    Skipped,
    /// `dry_run`: would import were this a real run.
    WouldImport,
    /// `dry_run`: would skip (for the same reason a real run would).
    WouldSkip,
}

/// Decoded DER triple returned by `decode_der` helpers: `(cert_der, key_der, chain_der)`.
pub type DecodedDer = (Vec<u8>, Vec<u8>, Vec<Vec<u8>>);

// ──────────────────────────────────────────────────────────────────────────────
// Bootstrap and login methods (UDS only; daemon-side interactive provider flows)
// ──────────────────────────────────────────────────────────────────────────────

/// Run a provider's full bootstrap flow on the daemon and stream notifications back.
/// The three provider flows: SSO (interactive device code + account/role selection),
/// IAM-user (client sends key material), Roles Anywhere (client sends cert/key DER).
pub const METHOD_CREDENTIAL_BOOTSTRAP: &str = "credential/bootstrap";

/// Re-authenticate using saved provider config. SSO re-runs the device code flow;
/// IAM-user with MFA asks for a code; other sources are no-ops.
pub const METHOD_CREDENTIAL_LOGIN: &str = "credential/login";

/// Client-to-daemon notification (no `id`) carrying the user's selection in response to a
/// `notifications/progress` step during bootstrap/login (account, role, or MFA code).
/// Not a dispatchable method — `serve_connection` routes it into the in-flight slot directly.
pub const METHOD_CREDENTIAL_BOOTSTRAP_RESPOND: &str = "credential/bootstrap/respond";

/// Re-seal the snapshot of every drifted load-bearing file in the caller's own caller root. Gated:
/// a drifted root raises one challenge whose description is the drifted files' contents.
pub const METHOD_FILE_REVALIDATE: &str = "file/revalidate";

/// Parameters for `file/revalidate`: none. The daemon derives the caller root from the peer uid,
/// and a snapshot covers its whole file, so a selector naming one environment or credential would
/// reseal more than it names (drift-detection Requirement 4.3). Unknown fields are refused.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevalidateParams {}

// ──────────────────────────────────────────────────────────────────────────────
// Provider-params inline types for profile/bootstrap
// ──────────────────────────────────────────────────────────────────────────────

/// The provider choice and its inline parameters for `profile/bootstrap`.
///
/// AwsIamUser and AwsRolesAnywhere contain secret material and do NOT implement Debug —
/// their manual Debug impls redact the secret fields.
///
/// # Security invariant — content only, no file paths
///
/// Every field in every `ProviderParams*` struct MUST carry content (keys, tokens, secrets,
/// configuration values), never a file path. If a caller supplies a path on the command line,
/// the **client** reads it and sends the contents; the daemon never opens caller-supplied paths.
///
/// This is the OS enforcement mechanism: the client process runs as the caller's uid, so the
/// kernel enforces filesystem access at `open()` time on the client side. The daemon, running as
/// a privileged service user, would bypass that check — giving any caller read access to any
/// file the daemon can open (confused-deputy). Keeping paths off the wire eliminates the attack
/// surface entirely rather than trying to validate paths after the fact.
///
/// Adding a `*_file` or `*_path` field to any `ProviderParams*` struct violates this invariant.
#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProviderParams {
    AwsIdcSso(ProviderParamsSso),
    AwsIamUser(ProviderParamsIamUser),
    AwsRolesAnywhere(ProviderParamsRa),
    #[serde(rename = "aws_web_identity")]
    AwsWebIdentity(ProviderParamsAwsWebIdentity),
    AwsLogin(ProviderParamsAwsLogin),
    Jwt(ProviderParamsJwt),
    Oauth(ProviderParamsOauth),
    JwtBearer(ProviderParamsJwtBearer),
    StaticSecret(ProviderParamsStaticSecret),
    /// A provider type not recognised by this version.
    #[serde(other)]
    Unknown,
}

impl fmt::Debug for ProviderParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AwsIdcSso(s) => f.debug_tuple("AwsIdcSso").field(s).finish(),
            Self::AwsIamUser(i) => f.debug_tuple("AwsIamUser").field(i).finish(),
            Self::AwsRolesAnywhere(r) => f.debug_tuple("AwsRolesAnywhere").field(r).finish(),
            Self::AwsWebIdentity(o) => f.debug_tuple("AwsWebIdentity").field(o).finish(),
            Self::AwsLogin(a) => f.debug_tuple("AwsLogin").field(a).finish(),
            Self::Jwt(j) => f.debug_tuple("Jwt").field(j).finish(),
            Self::Oauth(o) => f.debug_tuple("Oauth").field(o).finish(),
            Self::JwtBearer(j) => f.debug_tuple("JwtBearer").field(j).finish(),
            Self::StaticSecret(s) => f.debug_tuple("StaticSecret").field(s).finish(),
            Self::Unknown => write!(f, "Unknown"),
        }
    }
}

/// `static-secret` provider params — carries the secret itself alongside the non-secret knobs,
/// the same shape `jwt` uses: the daemon-side bootstrap seals it inline, so a client holding the
/// secret needs no second round trip. Debug redacts the secret (manual impl below). Rotating it
/// later is another [`METHOD_CREDENTIAL_BOOTSTRAP`] with a fresh value — there is no standalone
/// seal method, and no way to ask credsd to obtain one.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ProviderParamsStaticSecret {
    /// The secret, verbatim. MUST NOT appear in logs or Debug output. Opaque: no structure is
    /// assumed and none is parsed.
    pub secret: String,
    /// Variable this credential projects as into a child process. `None` means the default
    /// (the credential name, upper-cased), the same one `jwt` uses.
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_var: Option<String>,
    /// Absolute expiry the user declared. `None` means the secret never expires — credsd
    /// cannot read a lifetime out of an opaque string and does not invent one.
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    /// Where the secret came from, recorded for diagnostics only. Never read at runtime and
    /// never interpolated into a daemon message: it is caller-supplied text.
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_source: Option<String>,
    /// `"human"`, `"automation"`, or `"agent"`. Absent keeps the tier a credential already has,
    /// and means `"human"` for a new one.
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_type: Option<String>,
}

impl fmt::Debug for ProviderParamsStaticSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderParamsStaticSecret")
            .field("secret", &"<redacted>")
            .field("env_var", &self.env_var)
            .field("expires_at", &self.expires_at)
            .field("secret_source", &self.secret_source)
            .field("identity_type", &self.identity_type)
            .finish()
    }
}

/// `jwt` provider params — carries the JWT itself alongside the non-secret knobs, following
/// the same pattern iam-user and roles-anywhere follow: the daemon-side bootstrap seals the
/// secret inline, so a client with the token already in hand does not need a second round trip.
/// Debug redacts the JWT (manual impl below). Re-sealing later is another
/// [`METHOD_CREDENTIAL_BOOTSTRAP`] with a fresh token — there is no standalone seal method.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ProviderParamsJwt {
    /// The bearer JWT. MUST NOT appear in logs or Debug output.
    pub jwt: String,
    /// Retained variable declaration for a future child-process projection.
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_var: Option<String>,
    /// `"human"`, `"automation"`, or `"agent"`. Absent keeps the tier a credential already has,
    /// and means `"human"` for a new one.
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_type: Option<String>,
}

impl fmt::Debug for ProviderParamsJwt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderParamsJwt")
            .field("jwt", &"<redacted>")
            .field("env_var", &self.env_var)
            .field("identity_type", &self.identity_type)
            .finish()
    }
}

/// `aws-web-identity` provider params — OAuth endpoints and a role ARN, no secrets, safe to Debug.
///
/// The authorization code, the PKCE verifier, and every token stay daemon-side: the client sends
/// these knobs, opens a browser at the URL the daemon reports, and never handles material.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderParamsAwsWebIdentity {
    #[serde(deserialize_with = "https_endpoint")]
    pub authorization_endpoint: String,
    #[serde(deserialize_with = "https_endpoint")]
    pub token_endpoint: String,
    pub client_id: String,
    /// Defaults to `["openid"]` rather than empty. The whole federation path depends on the AS
    /// returning an id_token — it is the JWT STS validates — and without the scope an AS may
    /// return only an opaque access token, which `web_identity_token` then falls back to and STS
    /// rejects with a message that blames the role ARN. Defaulted here as well as in the CLI
    /// because the CLI is not the only caller of this RPC.
    #[serde(
        default = "default_oauth_scopes",
        deserialize_with = "ensure_openid_scope"
    )]
    pub scopes: Vec<String>,
    pub role_arn: String,
    /// STS region. Required, with no default: a missing region is a parse error, not a guess.
    pub region: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_seconds: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_session_name: Option<String>,
    /// `"human"`, `"automation"`, or `"agent"`. Absent keeps the tier a credential already has,
    /// and means `"human"` for a new one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_type: Option<String>,
    /// Fixed loopback port for the OAuth callback server. Use when the IdP requires
    /// an exact redirect URI (e.g. Cognito). Omit for ephemeral.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_port: Option<u16>,
}

/// `aws-login` provider params — no secrets, safe to Debug. `remote` picks one of Sign-In's two
/// devtools clients and the redirect shape that client allows, so there is no `client_id` knob.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderParamsAwsLogin {
    /// Sign-In region. Required, with no default: a missing region is a parse error, not a guess.
    pub region: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_port: Option<u16>,
    /// Cross-device login: no loopback listener, and the user carries the authorization result
    /// back by hand. For a host whose browser is somewhere else, such as one reached over SSH.
    #[serde(default)]
    pub remote: bool,
    /// `"human"`, `"automation"`, or `"agent"`. Absent keeps the tier a credential already has,
    /// and means `"human"` for a new one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_type: Option<String>,
}

/// SSO provider params — no secrets, safe to Debug.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderParamsSso {
    pub start_url: String,
    /// Region of the IAM Identity Center instance. Required, with no default.
    pub sso_region: String,
    /// With `role_name`, the pair this credential signs in for. Both or neither, like `GetParams`'s
    /// pair, which the handler enforces over the two fields together. Checked here, also like
    /// `GetParams`'s pair: an empty value would otherwise reach the gate as a pair the challenge
    /// renders as nothing and the sign-in then resolves interactively, installing one the approver
    /// never saw, and a malformed one would be stored as a pair `credential/get` can never match.
    #[serde(
        default,
        deserialize_with = "optional_account_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub account_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "optional_role_name",
        skip_serializing_if = "Option::is_none"
    )]
    pub role_name: Option<String>,
    /// `"human"`, `"automation"`, or `"agent"`. Absent keeps the tier a credential already has,
    /// and means `"human"` for a new one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_type: Option<String>,
    /// Other pairs a request may select; stored as `SsoConfig::allowed_roles`. Absent keeps the
    /// list a credential already has, so an empty list is the only way to clear one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_roles: Option<Vec<crate::config::RolePair>>,
    /// Sign in with the device-code flow. Absent selects authorization code, whatever the
    /// credential stored before (`aws-idc-sso-sign-in` Requirement 1.3).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub remote: bool,
    /// Fixed loopback port for the authorization-code redirect, `1024..=65535`. Refused beside
    /// `remote`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_port: Option<u16>,
}

/// IAM-user provider params — contains secret material; Debug redacts `secret_access_key`.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ProviderParamsIamUser {
    #[zeroize(skip)]
    #[serde(deserialize_with = "key_id")]
    pub access_key_id: String,
    /// The long-term secret access key. MUST NOT appear in logs or Debug output.
    pub secret_access_key: String,
    #[zeroize(skip)]
    pub region: String,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_seconds: Option<i32>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa_serial: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_type: Option<String>,
}

impl fmt::Debug for ProviderParamsIamUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderParamsIamUser")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"<redacted>")
            .field("region", &self.region)
            .field("duration_seconds", &self.duration_seconds)
            .field("mfa_serial", &self.mfa_serial)
            .field("identity_type", &self.identity_type)
            .finish()
    }
}

/// Roles Anywhere provider params — contains secret key material; Debug redacts `key_der`.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ProviderParamsRa {
    #[zeroize(skip)]
    pub trust_anchor_arn: String,
    #[zeroize(skip)]
    pub profile_arn: String,
    #[zeroize(skip)]
    pub role_arn: String,
    /// Base64-encoded DER of the leaf certificate (not secret).
    #[zeroize(skip)]
    pub cert_der: String,
    /// Base64-encoded DER of the private key. MUST NOT appear in logs or Debug output.
    pub key_der: String,
    /// PEM tag identifying the key format: `"PKCS8"`, `"RSA"`, or `"EC"`.
    #[zeroize(skip)]
    pub key_tag: String,
    /// Base64-encoded DER of each intermediate certificate (empty if no chain).
    #[zeroize(skip)]
    #[serde(default)]
    pub chain_der: Vec<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_seconds: Option<i32>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_session_name: Option<String>,
    #[zeroize(skip)]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "https_endpoint_opt"
    )]
    pub endpoint_url: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_type: Option<String>,
}

impl fmt::Debug for ProviderParamsRa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderParamsRa")
            .field("trust_anchor_arn", &self.trust_anchor_arn)
            .field("profile_arn", &self.profile_arn)
            .field("role_arn", &self.role_arn)
            .field("cert_der", &"<der>")
            .field("key_der", &"<redacted>")
            .field("key_tag", &self.key_tag)
            .field("chain_der_count", &self.chain_der.len())
            .field("region", &self.region)
            .finish()
    }
}

impl ProviderParamsRa {
    /// Decode the base64-encoded cert, key, and chain DERs.
    /// Returns `(cert_der, key_der, chain_der)`.
    /// `key_der` bytes are returned in a `Vec<u8>` — the caller wraps it in `Zeroizing`.
    pub fn decode_der(&self) -> Result<DecodedDer, String> {
        let cert = BASE64
            .decode(&self.cert_der)
            .map_err(|e| format!("cert_der: {e}"))?;
        let key = BASE64
            .decode(&self.key_der)
            .map_err(|e| format!("key_der: {e}"))?;
        let chain = self
            .chain_der
            .iter()
            .enumerate()
            .map(|(i, b)| BASE64.decode(b).map_err(|e| format!("chain_der[{i}]: {e}")))
            .collect::<Result<Vec<_>, _>>()?;
        Ok((cert, key, chain))
    }
}

/// `oauth` provider params — client-credentials (2LO) token endpoint. `client_secret` is
/// secret material; Debug redacts it.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ProviderParamsOauth {
    #[zeroize(skip)]
    pub token_url: String,
    #[zeroize(skip)]
    pub client_id: String,
    /// The OAuth 2.0 client secret (client_secret_basic). Mutually exclusive with
    /// `private_key_pem`. MUST NOT appear in logs or Debug output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// PEM-encoded ES256 private key for `private_key_jwt` client authentication.
    /// Stored encrypted at rest; never written to credentials.toml.
    /// Mutually exclusive with `client_secret`. MUST NOT appear in logs or Debug output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key_pem: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_type: Option<String>,
}

impl fmt::Debug for ProviderParamsOauth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderParamsOauth")
            .field("token_url", &self.token_url)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "private_key_pem",
                &self.private_key_pem.as_ref().map(|_| "<redacted>"),
            )
            .field("scope", &self.scope)
            .field("identity_type", &self.identity_type)
            .finish()
    }
}

/// `jwt-bearer` provider params. The assertion is content, not a path: the client reads
/// the assertion file and passes its bytes, ensuring access is bounded by the caller's
/// own permissions. MUST NOT appear in logs or Debug output.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ProviderParamsJwtBearer {
    #[zeroize(skip)]
    #[serde(deserialize_with = "https_endpoint")]
    pub token_url: String,
    /// The signed JWT assertion. Sealed to disk at bootstrap; never stored in credentials.toml.
    pub assertion: String,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_type: Option<String>,
}

impl fmt::Debug for ProviderParamsJwtBearer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderParamsJwtBearer")
            .field("token_url", &self.token_url)
            .field("assertion", &"<redacted>")
            .field("client_id", &self.client_id)
            .field("scope", &self.scope)
            .field("identity_type", &self.identity_type)
            .finish()
    }
}

/// Params for [`METHOD_CREDENTIAL_BOOTSTRAP`].
#[derive(Debug, Serialize, Deserialize)]
pub struct ProfileBootstrapParams {
    /// The credential to create or replace. Bootstrap never writes an environment
    /// (`credential-retrieval-api` Requirement 16). Exactly one of this and `name_prefix`.
    #[serde(
        default,
        deserialize_with = "optional_credential_name",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential: Option<String>,
    /// `aws-login` only: name the credential from the identity that signs in, under this prefix
    /// (`aws-login-identity` Requirement 4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_prefix: Option<String>,
    /// The credential's tag set after the bootstrap. Absent keeps an existing credential's set;
    /// a new credential starts with none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<crate::tags::Tags>,
    /// A boundary policy's text for the credential (`scoped-credentials` Requirement 2.7).
    /// Checked before any sign-in starts and tried with AWS after it, before anything is stored.
    /// Absent keeps an existing credential's boundary; a bootstrap never removes one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boundary_policy: Option<Scope>,
    pub provider: ProviderParams,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

/// Params for [`METHOD_CREDENTIAL_LOGIN`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileLoginParams {
    #[serde(deserialize_with = "credential_name")]
    pub credential: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

/// Client-to-daemon notification for [`METHOD_CREDENTIAL_BOOTSTRAP_RESPOND`].
/// Carries the user's selection (account id, role name, or MFA code).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapRespondParams {
    pub selection: String,
}

// ──────────────────────────────────────────────────────────────────────────────
// Progress notification payload types for streaming bootstrap/login
// ──────────────────────────────────────────────────────────────────────────────

/// One entry in the account list sent during SSO account selection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountInfo {
    pub id: String,
    pub name: String,
    pub email: String,
}

/// `params` payload of a `notifications/progress` notification.
///
/// Externally tagged on `type` so the client can branch on the step without knowing
/// every variant. The tag values are stable wire strings — changing one is a breaking
/// protocol change.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProgressParams {
    /// SSO device-code flow has started. The client opens the browser and shows the code.
    DeviceCode {
        verification_uri: String,
        user_code: String,
    },
    /// SSO token polling is in progress. The client may show a spinner; no action needed.
    Polling,
    /// SSO account selection required. The client shows the list and sends a respond notification.
    SelectAccount { accounts: Vec<AccountInfo> },
    /// SSO role selection required. The client shows the list and sends a respond notification.
    SelectRole { roles: Vec<String> },
    /// Identity Center would not list the sign-in's accounts, so there are no choices to offer:
    /// the client asks for an account id and sends it as a respond notification
    /// (`aws-idc-sso-sign-in` 4.4).
    ///
    /// Its own step type, not a [`SelectAccount`](Self::SelectAccount) with an empty list: a
    /// client that renders a picker cannot render one here, and the answer is checked against the
    /// same rule `account_id` takes on a request rather than against a list.
    ///
    /// `reason` is [`REASON_LISTING_REFUSED`](crate::rpc::REASON_LISTING_REFUSED) or
    /// [`REASON_LISTING_UNAVAILABLE`](crate::rpc::REASON_LISTING_UNAVAILABLE), and `detail` is
    /// Identity Center's own text where it gave one, so a client keys on the value and never on
    /// the text.
    EnterAccountId {
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    /// The role half, with [`EnterAccountId`](Self::EnterAccountId)'s fields: sent after an
    /// answered `enter_account_id`, or alone when the account is settled and only the role
    /// listing failed (4.4).
    ///
    /// `account_id` is the account the role will be in — the settled one, or the one the client
    /// has just entered — and is always present. It is the only account field every path here can
    /// promise: where the account listing itself failed there is no name or email to send.
    EnterRoleName {
        reason: String,
        account_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    /// IAM-user MFA code required. The client prompts stdin and sends a respond notification.
    MfaRequired { serial: String },
    /// An OAuth authorization-code flow is waiting on the browser. The client opens `url`; the
    /// daemon is already listening on the loopback `redirect_uri` embedded in it.
    ///
    /// No response notification follows — unlike the `Select*` steps, the answer arrives out of
    /// band, as the IdP's redirect to the daemon's own listener. The client's only job is to open
    /// the URL, which carries no secret: the PKCE challenge is public and the verifier never
    /// leaves the daemon.
    AuthorizeUrl { url: String },
    /// A cross-device OAuth authorization-code flow is waiting on a browser the daemon cannot be
    /// redirected to. The client shows `url`, then sends the value the provider's confirmation
    /// page displayed back as a respond notification.
    ///
    /// Unlike [`AuthorizeUrl`](Self::AuthorizeUrl) the answer cannot arrive out of band, which is
    /// the whole reason this step exists: there is no listener for the redirect to reach. What
    /// the user pastes carries an authorization code, so a client MUST NOT log or echo it.
    AuthorizeCode { url: String },
    /// A progress step not recognised by this version — the client should skip it.
    #[serde(other)]
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::{Id, Request, Response, Version, CODE_INVALID_PARAMS};

    /// An access key id decodes, unchanged, as bootstrap params exactly when a request header can
    /// carry it (`signable_key_id`), and is refused at decode otherwise: the SDK signer panics on
    /// an id it cannot put in a header. An import profile decodes every id unchanged, since
    /// `import::decide` skips that one profile rather than failing the call.
    fn assert_key_id_decodes_only_when_signable(id: &str) {
        let printable = !id.is_empty() && id.bytes().all(|b| b.is_ascii_graphic());
        let fields = serde_json::json!({
            "credential": "work",
            "access_key_id": id,
            "secret_access_key": "s",
            "region": "us-east-1",
        });
        match serde_json::from_value::<ProviderParamsIamUser>(fields.clone()) {
            Ok(p) => assert!(
                printable && p.access_key_id == id,
                "accepted {id:?} as {:?}",
                p.access_key_id
            ),
            Err(e) => assert!(
                !printable && e.to_string().contains("access_key_id"),
                "refused {id:?}: {e}"
            ),
        }
        let profile = serde_json::from_value::<ImportProfile>(fields).expect("an import decodes");
        assert_eq!(profile.access_key_id, id);
    }

    /// Every ASCII byte, a non-ASCII one, the empty id, and real-shaped long-term and session ids.
    #[test]
    fn an_access_key_id_decodes_only_when_a_header_can_carry_it() {
        (0u8..=127)
            .map(|b| format!("AKIA{}", b as char))
            .chain(
                [
                    "AKIA\u{e9}",
                    "",
                    "AKIAIOSFODNN7EXAMPLE",
                    "ASIAIOSFODNN7EXAMPLE",
                ]
                .map(String::from),
            )
            .for_each(|id| assert_key_id_decodes_only_when_signable(&id));
    }

    proptest::proptest! {
        #[test]
        fn an_arbitrary_access_key_id_decodes_only_when_a_header_can_carry_it(
            id in proptest::prop_oneof![
                proptest::arbitrary::any::<String>(),
                "(AKIA|ASIA)[A-Z0-9]{16}",
                "(AKIA|ASIA)[A-Z0-9]{0,16}[\\x00-\\x1f\\x7f ]",
            ]
        ) {
            assert_key_id_decodes_only_when_signable(&id);
        }
    }

    /// The endpoint check is the daemon's only defense against being told to POST a PKCE
    /// verifier and a refresh token somewhere in cleartext. Asserted through `Request::params_as`,
    /// the path every caller actually takes.
    /// A raw RPC caller that omits `region` must be refused at parse time, before any approval
    /// challenge is built. The field is `String`, so there is no absent state to guess a default for.
    #[test]
    fn aws_web_identity_rpc_without_region_fails_to_parse() {
        let value = serde_json::json!({
            "credential": "dev",
            "provider": {
                "type": "aws_web_identity",
                "authorization_endpoint": "https://idp.example/authorize",
                "token_endpoint": "https://idp.example/token",
                "client_id": "cid",
                "role_arn": "arn:aws:iam::111111111111:role/r"
            }
        });
        let map = value.as_object().expect("object").clone();
        let err = Request {
            jsonrpc: Version::V2,
            id: Id::from(1),
            method: "profile/bootstrap".into(),
            params: Some(map),
        }
        .params_as::<ProfileBootstrapParams>()
        .expect_err("missing region must not parse");
        assert!(err.to_string().contains("missing field `region`"), "{err}");
    }

    /// A raw RPC `aws_iam_user` payload without `region` is refused at parse time, before any
    /// approval challenge. The field is `String`, so there is no absent state to default.
    #[test]
    fn aws_iam_user_rpc_without_region_fails_to_parse() {
        let value = serde_json::json!({
            "credential": "dev",
            "provider": {
                "type": "aws_iam_user",
                "access_key_id": "AKIAEXAMPLE",
                "secret_access_key": "secret"
            }
        });
        let map = value.as_object().expect("object").clone();
        let err = Request {
            jsonrpc: Version::V2,
            id: Id::from(1),
            method: "profile/bootstrap".into(),
            params: Some(map),
        }
        .params_as::<ProfileBootstrapParams>()
        .expect_err("missing region must not parse");
        assert!(err.to_string().contains("missing field `region`"), "{err}");
    }

    proptest::proptest! {
        /// The logout result on the wire: only `none` is not signed out, only `failed` carries a
        /// start URL and an access token expiry, and every outcome reads back as it was written.
        #[test]
        fn a_logout_result_carries_a_start_url_only_when_the_provider_logout_failed(
            url in ".*",
            expires in proptest::option::of(".*"),
            pick in 0usize..5,
        ) {
            let provider = [
                ProviderLogout::Ended,
                ProviderLogout::TokenRejected,
                ProviderLogout::LocalOnly,
                ProviderLogout::None,
                ProviderLogout::Failed { start_url: url, access_token_expires_at: expires.clone() },
            ][pick].clone();
            let result = LogoutResult::from(provider.clone());
            let wire = serde_json::to_value(&result).unwrap();
            let failed = matches!(provider, ProviderLogout::Failed { .. });
            proptest::prop_assert_eq!(&wire["signed_out"], &serde_json::json!(provider != ProviderLogout::None));
            proptest::prop_assert_eq!(wire.get("start_url").is_some(), failed);
            proptest::prop_assert_eq!(wire.get("access_token_expires_at").is_some(), failed && expires.is_some());
            proptest::prop_assert_eq!(serde_json::from_value::<LogoutResult>(wire).unwrap(), result);
        }
    }

    proptest::proptest! {
        /// A raw `aws_login` RPC caller that omits `region` is refused at parse time, whatever else
        /// the payload carries; a present region of any string parses. Region is `String`, so the
        /// approval challenge never has an absent value to describe.
        #[test]
        fn aws_login_rpc_region_presence_decides_the_parse(
            region in proptest::option::of(".*"),
            callback_port in proptest::option::of(proptest::num::u16::ANY),
            remote in proptest::bool::ANY,
            identity_type in proptest::option::of(proptest::sample::select(vec!["human", "automation", "agent"])),
        ) {
            let mut provider = serde_json::Map::new();
            provider.insert("type".into(), "aws_login".into());
            provider.insert("remote".into(), remote.into());
            if let Some(port) = callback_port {
                provider.insert("callback_port".into(), port.into());
            }
            if let Some(kind) = identity_type {
                provider.insert("identity_type".into(), kind.into());
            }
            if let Some(region) = &region {
                provider.insert("region".into(), region.as_str().into());
            }
            let params = serde_json::json!({ "credential": "dev", "provider": provider });
            let parsed = Request {
                jsonrpc: Version::V2,
                id: Id::from(1),
                method: "profile/bootstrap".into(),
                params: params.as_object().cloned(),
            }
            .params_as::<ProfileBootstrapParams>();
            match region {
                Some(_) => proptest::prop_assert!(parsed.is_ok(), "{:?}", parsed.err()),
                None => {
                    let err = parsed.expect_err("missing region must not parse");
                    proptest::prop_assert!(
                        err.to_string().contains("missing field `region`"),
                        "{err}"
                    );
                }
            }
        }
    }

    proptest::proptest! {
        /// `account_id` and `role_name` parse exactly when they satisfy Identity Center's rules,
        /// independently of each other, and a rejection names the field without echoing the value
        /// (credential-retrieval-api Requirement 17 AC 2). Both-or-neither is the handler's to
        /// decide, so either field alone still parses here.
        #[test]
        fn a_role_pair_parses_exactly_when_each_part_is_well_formed(
            account_id in proptest::option::of(proptest::prop_oneof![
                "[0-9]{12}",
                "[0-9]{0,14}",
                ".{0,16}",
            ]),
            role_name in proptest::option::of(proptest::prop_oneof![
                "[A-Za-z0-9+=,.@_-]{1,64}",
                "[A-Za-z0-9+=,.@_-]{60,70}",
                ".{0,70}",
            ]),
        ) {
            let account_ok = |v: &str| v.len() == 12 && v.bytes().all(|b| b.is_ascii_digit());
            let role_ok = |v: &str| {
                (1..=64).contains(&v.len())
                    && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-".contains(&b))
            };
            let mut params = serde_json::json!({ "credential": "sso.acme" });
            if let Some(v) = &account_id {
                params["account_id"] = v.as_str().into();
            }
            if let Some(v) = &role_name {
                params["role_name"] = v.as_str().into();
            }
            let parsed = Request {
                jsonrpc: Version::V2,
                id: Id::from(1),
                method: METHOD_CREDENTIAL_GET.into(),
                params: params.as_object().cloned(),
            }
            .params_as::<GetParams>();

            let bad = [
                ("account_id", account_id.as_deref().filter(|v| !account_ok(v))),
                ("role_name", role_name.as_deref().filter(|v| !role_ok(v))),
            ]
            .into_iter()
            .find_map(|(field, value)| value.map(|v| (field, v)));
            match bad {
                None => {
                    let parsed = parsed.map_err(|e| e.message.clone());
                    proptest::prop_assert!(parsed.is_ok(), "{:?}", parsed.err());
                    let parsed = parsed.expect("checked");
                    proptest::prop_assert_eq!(parsed.account_id.as_deref(), account_id.as_deref());
                    proptest::prop_assert_eq!(parsed.role_name.as_deref(), role_name.as_deref());
                }
                Some((field, value)) => {
                    let err = parsed.expect_err("a malformed part must not parse");
                    proptest::prop_assert_eq!(err.code, CODE_INVALID_PARAMS);
                    proptest::prop_assert!(err.message.contains(field), "{}", err.message);
                    if value.chars().count() >= 8 {
                        proptest::prop_assert!(!err.message.contains(value), "{}", err.message);
                    }
                }
            }
        }
    }

    /// A raw RPC `aws_idc_sso` payload without `sso_region` is refused at parse time, before any
    /// approval challenge, the same as `aws_web_identity`.
    #[test]
    fn aws_idc_sso_rpc_without_sso_region_fails_to_parse() {
        let value = serde_json::json!({
            "credential": "dev",
            "provider": {
                "type": "aws_idc_sso",
                "start_url": "https://example.awsapps.com/start"
            }
        });
        let map = value.as_object().expect("object").clone();
        let err = Request {
            jsonrpc: Version::V2,
            id: Id::from(1),
            method: "profile/bootstrap".into(),
            params: Some(map),
        }
        .params_as::<ProfileBootstrapParams>()
        .expect_err("missing sso_region must not parse");
        assert!(
            err.to_string().contains("missing field `sso_region`"),
            "{err}"
        );
    }

    /// A bootstrap's pair is checked by the rules `credential/get`'s pair is, so the two cannot
    /// disagree about which pairs exist. An empty `account_id` used to reach the gate as a value
    /// the challenge rendered as nothing and the sign-in then resolved interactively, installing a
    /// pair the approver never saw; `"123"` used to be stored as a pair `credential/get`'s own
    /// validator can never match.
    #[test]
    fn an_sso_bootstrap_refuses_a_malformed_role_pair() {
        let parse = |account_id: &str, role_name: &str| {
            let params = serde_json::json!({
                "credential": "sso.acme",
                "provider": {
                    "type": "aws_idc_sso",
                    "start_url": "https://example.awsapps.com/start",
                    "sso_region": "us-east-1",
                    "account_id": account_id,
                    "role_name": role_name,
                }
            });
            Request {
                jsonrpc: Version::V2,
                id: Id::from(1),
                method: METHOD_CREDENTIAL_BOOTSTRAP.into(),
                params: params.as_object().cloned(),
            }
            .params_as::<ProfileBootstrapParams>()
        };

        parse("111111111111", "Developer").expect("a well-formed pair parses");
        for (account_id, role_name, field) in [
            ("", "Developer", "account_id"),
            ("123", "Developer", "account_id"),
            ("1111111111111", "Developer", "account_id"),
            ("11111111111a", "Developer", "account_id"),
            ("111111111111", "", "role_name"),
            ("111111111111", "Dev\u{1b}[2J", "role_name"),
        ] {
            let err = parse(account_id, role_name).expect_err("a malformed pair must not parse");
            assert_eq!(err.code, CODE_INVALID_PARAMS, "{err:?}");
            assert!(err.message.contains(field), "{}", err.message);
            assert!(!err.message.contains('\u{1b}'), "{}", err.message);
        }
    }

    #[test]
    fn aws_web_identity_endpoints_must_be_https_without_userinfo() {
        let params = |endpoint: &str| {
            serde_json::json!({
                "credential": "dev",
                "provider": {
                    "type": "aws_web_identity",
                    "authorization_endpoint": "https://idp.example/authorize",
                    "token_endpoint": endpoint,
                    "client_id": "cid",
                    "role_arn": "arn:aws:iam::111111111111:role/r",
                    "region": "us-east-1"
                }
            })
        };
        let decode = |endpoint: &str| {
            let value = params(endpoint);
            let map = value.as_object().expect("object").clone();
            Request {
                jsonrpc: Version::V2,
                id: Id::from(1),
                method: "profile/bootstrap".into(),
                params: Some(map),
            }
            .params_as::<ProfileBootstrapParams>()
        };

        assert!(decode("https://idp.example/token").is_ok());
        // `scopes` omitted must default to openid, not to empty: an AS given no scope may return
        // no id_token, and STS then rejects the opaque access token.
        let decoded = decode("https://idp.example/token").expect("decode");
        match decoded.provider {
            ProviderParams::AwsWebIdentity(oauth) => {
                assert_eq!(oauth.scopes, vec!["openid".to_string()])
            }
            other => panic!("expected aws_web_identity, got {other:?}"),
        }
        assert!(decode("https://idp.example:8443/token?x=1").is_ok());

        // Explicit routes to a missing `openid`: `[]` skips the field's default (serde only
        // fires it on ABSENT), and `["profile"]` never contained `openid`. Both must land on a
        // scope list that starts with `openid`, since the whole federation path depends on it.
        let with_scopes = |scopes: serde_json::Value| {
            let mut v = params("https://idp.example/token");
            v["provider"]["scopes"] = scopes;
            let map = v.as_object().expect("object").clone();
            Request {
                jsonrpc: Version::V2,
                id: Id::from(1),
                method: "profile/bootstrap".into(),
                params: Some(map),
            }
            .params_as::<ProfileBootstrapParams>()
            .expect("decode")
        };
        for (input, want) in [
            (serde_json::json!([]), vec!["openid".to_string()]),
            (
                serde_json::json!(["profile"]),
                vec!["openid".to_string(), "profile".to_string()],
            ),
            (
                serde_json::json!(["openid", "profile"]),
                vec!["openid".to_string(), "profile".to_string()],
            ),
        ] {
            let decoded = with_scopes(input.clone());
            match decoded.provider {
                ProviderParams::AwsWebIdentity(oauth) => {
                    assert_eq!(oauth.scopes, want, "input {input}")
                }
                other => panic!("expected aws_web_identity, got {other:?}"),
            }
        }

        for rejected in [
            "http://idp.example/token",
            "HTTP://idp.example/token",
            "https://user:pass@idp.example/token",
            "https://",
            "idp.example/token",
            "file:///etc/passwd",
            // Percent-encoded @ bypass: WHATWG decodes %40, making the URL either
            // invalid (bad domain) or expose userinfo — rejected either way.
            "https://trusted.example.com%40attacker.com/token",
        ] {
            assert!(
                decode(rejected).is_err(),
                "{rejected} must be rejected as a token endpoint"
            );
        }
    }

    #[test]
    fn ra_endpoint_url_rejects_crafted_urls() {
        let make = |endpoint: Option<&str>| {
            let mut obj = serde_json::json!({
                "trust_anchor_arn": "arn:aws:rolesanywhere:us-east-1:111111111111:trust-anchor/ta",
                "profile_arn": "arn:aws:rolesanywhere:us-east-1:111111111111:profile/p",
                "role_arn": "arn:aws:iam::111111111111:role/r",
                "cert_der": "dGVzdA==",
                "key_der": "dGVzdA==",
                "key_tag": "PRIVATE KEY"
            });
            if let Some(url) = endpoint {
                obj["endpoint_url"] = serde_json::json!(url);
            }
            serde_json::from_value::<ProviderParamsRa>(obj)
        };

        assert!(make(None).is_ok(), "absent endpoint_url must be accepted");
        assert!(
            make(Some("https://rolesanywhere.us-east-1.amazonaws.com")).is_ok(),
            "clean https URL must be accepted"
        );

        for rejected in [
            "http://rolesanywhere.us-east-1.amazonaws.com",
            "https://user@rolesanywhere.us-east-1.amazonaws.com",
            // %40 (percent-encoded @) bypass — WHATWG decodes it, either surfacing
            // userinfo or making the domain invalid; either way it is rejected.
            "https://trusted.amazonaws.com%40attacker.com",
        ] {
            assert!(
                make(Some(rejected)).is_err(),
                "{rejected} must be rejected as an RA endpoint_url"
            );
        }
    }

    /// Every projection input must survive the round trip. A field added to `EnvConfig` and not
    /// to `Projection` (or to either `From`) makes a client-side materialization silently drop
    /// it, which is the failure Req 6 AC 3 exists to prevent.
    #[test]
    fn projection_round_trips_every_field_it_carries() {
        let env = crate::config::EnvConfig {
            region: Some("us-west-2".into()),
            sdk: Some(crate::config::SdkSettings {
                endpoint_url: Some("https://localhost:4566".into()),
                max_attempts: Some(7),
                ..Default::default()
            }),
            cli: Some(crate::config::CliSettings {
                output: Some("json".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let projection = Projection::from(&env);
        let back = crate::config::EnvConfig::from(&projection);

        assert_eq!(Projection::from(&back), projection);
        assert_eq!(back.region, env.region);
        // Compared through TOML because neither settings type is `PartialEq`, and this asserts
        // over every field rather than a hand-picked few.
        let rendered = |e: &crate::config::EnvConfig| toml::to_string(e).expect("serialize");
        assert_eq!(rendered(&back), rendered(&env));
    }

    /// The two fields deliberately absent from the wire must not reappear via the inverse:
    /// `identity_type` is an authorization input the daemon does not disclose, and the credential
    /// list travels as `ProfileManifest::credentials`.
    #[test]
    fn projection_does_not_carry_credentials_or_identity_type() {
        let env = crate::config::EnvConfig {
            credentials: vec!["ra-main".into()],
            identity_type: crate::config::IdentityType::Agent,
            region: Some("us-east-1".into()),
            ..Default::default()
        };
        let back = crate::config::EnvConfig::from(&Projection::from(&env));
        assert!(back.credentials.is_empty());
        assert_eq!(
            back.identity_type,
            crate::config::IdentityType::default(),
            "identity_type must not travel on the manifest"
        );
    }

    /// The discriminant and the configured source must agree about what a credential can be
    /// projected as: the daemon sends the discriminant and the client resolves the projection
    /// from it, so a disagreement is a credential the daemon serves and the client cannot render.
    #[test]
    fn source_type_and_credential_source_agree_on_supported_projections() {
        use crate::config::credentials::CredentialSource;
        use crate::config::{IamUserConfig, RolesAnywhereConfig, SsoConfig};

        let sources = [
            CredentialSource::AwsIdcSso(SsoConfig {
                start_url: "https://example.awsapps.com/start".into(),
                sso_region: "us-east-1".into(),
                account_id: "111111111111".into(),
                role_name: "Admin".into(),
                identity_type: Default::default(),
                allowed_roles: Vec::new(),
                remote: false,
                callback_port: None,
            }),
            CredentialSource::AwsIamUser(IamUserConfig {
                region: "us-east-1".into(),
                duration_seconds: None,
                mfa_serial: None,
                identity_type: Default::default(),
            }),
            CredentialSource::AwsRolesAnywhere(RolesAnywhereConfig {
                trust_anchor_arn: "arn:aws:rolesanywhere:us-east-1:1:trust-anchor/ta".into(),
                profile_arn: "arn:aws:rolesanywhere:us-east-1:1:profile/p".into(),
                role_arn: "arn:aws:iam::1:role/r".into(),
                region: None,
                duration_seconds: None,
                role_session_name: None,
                endpoint_url: None,
                identity_type: Default::default(),
            }),
            CredentialSource::Unsupported,
        ];
        for source in sources {
            let discriminant = source.source_type();
            assert_eq!(
                source.supported_projections(),
                crate::projection::supported(discriminant),
                "{discriminant:?}"
            );
            assert_eq!(source.type_name(), discriminant.as_str());
        }
    }

    const SECRET_KEY: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    const SESSION_TOKEN: &str = "FwoGZXIvYXdzEBYaDHNlY3JldA";

    fn credential_result() -> CredentialResult {
        CredentialResult {
            credential: "login".into(),
            material: Material::SessionCredentials {
                access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
                secret_access_key: SECRET_KEY.into(),
                session_token: SESSION_TOKEN.into(),
            },
            expires_at: Some(DateTime::from_timestamp(1_800_000_000, 0).expect("valid timestamp")),
            provenance: Provenance::CachedShared,
        }
    }

    const BEARER_TOKEN: &str = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1In0.c2ln";

    fn token_result() -> CredentialResult {
        CredentialResult {
            credential: "login".into(),
            material: Material::AccessToken {
                token: BEARER_TOKEN.into(),
                token_type: "Bearer".into(),
            },
            expires_at: Some(DateTime::from_timestamp(1_800_000_000, 0).expect("valid timestamp")),
            provenance: Provenance::CachedShared,
        }
    }

    /// A credential with no issuer-stated lifetime must serialize `expires_at` as an explicit
    /// `null`, never as an absent key. The distinction is the consumer's: `null` says "never
    /// expires", an absent field says "this daemon did not tell me", and only one of those is
    /// safe to cache forever. A `skip_serializing_if` on the field would silently convert the
    /// first into the second and pass every round-trip test, so the key's presence is asserted
    /// directly against the JSON.
    #[test]
    fn a_missing_expiry_serializes_as_explicit_null() {
        let mut result = token_result();
        result.expires_at = None;

        let json = serde_json::to_value(&result).expect("serialize");
        let obj = json.as_object().expect("object");
        assert!(
            obj.contains_key("expires_at"),
            "expires_at must be present as null, not omitted: {json}"
        );
        assert_eq!(obj["expires_at"], serde_json::Value::Null, "{json}");

        let text = serde_json::to_string(&result).expect("serialize");
        assert!(text.contains("\"expires_at\":null"), "{text}");
    }

    /// The null is understood on the way back in, so a consumer and the daemon agree that the
    /// field is absent-of-expiry rather than absent-of-information.
    #[test]
    fn an_explicit_null_expiry_round_trips() {
        let mut result = token_result();
        result.expires_at = None;

        let text = serde_json::to_string(&result).expect("serialize");
        let back: CredentialResult = serde_json::from_str(&text).expect("deserialize");
        assert!(back.expires_at.is_none());
    }

    fn atomic_params(profile: &str) -> GetParams {
        GetParams {
            environment: Some(profile.into()),
            credential: None,
            account_id: None,
            role_name: None,
            scope: None,
            claim: None,
            request_id: None,
        }
    }

    fn entry() -> CredentialEntry {
        CredentialEntry {
            projection: None,
            credential: "login".into(),
            kind: CredentialType::SessionCredentials,
            source: CredentialSourceType::AwsIdcSso,
            env_var: None,
            status: SessionStatus::Active,
            default: true,
        }
    }

    #[test]
    fn method_names_are_singular_and_do_not_collide_with_mcp() {
        assert_eq!(METHOD_CREDENTIAL_GET, "credential/get");
        assert_eq!(METHOD_ENVIRONMENT_CREDENTIALS, "environment/credentials");
        assert_eq!(METHOD_CREDENTIAL_LIST, "credential/list");
        assert_eq!(METHOD_PROFILE_DESCRIBE, "environment/describe");
        assert_eq!(METHOD_SYSTEM_HEALTH, "system/health");
        for reserved in ["initialize", "tools/list", "tools/call"] {
            assert!(![
                METHOD_CREDENTIAL_GET,
                METHOD_ENVIRONMENT_CREDENTIALS,
                METHOD_CREDENTIAL_LIST,
                METHOD_PROFILE_DESCRIBE,
                METHOD_SYSTEM_HEALTH,
            ]
            .contains(&reserved));
        }
    }

    #[test]
    fn absent_claim_is_unstated() {
        let params: GetParams =
            serde_json::from_str("{\"environment\":\"dev\"}").expect("must deserialize");
        assert_eq!(params.claim, None);
    }

    #[test]
    fn agentic_claim_is_the_only_recognized_value() {
        let params: GetParams =
            serde_json::from_str("{\"environment\":\"dev\",\"claim\":\"agentic\"}")
                .expect("must deserialize");
        assert_eq!(params.claim, Some(Claim::Agentic));
        assert_eq!(
            serde_json::to_string(&Claim::Agentic).expect("serialize"),
            "\"agentic\""
        );
    }

    #[test]
    fn no_serialized_form_asserts_non_agent_status() {
        // Structured forms (bool, number, object) must not deserialize — only string
        // enum values are valid. Unknown string values parse as Claim::Unknown (graceful
        // degradation) rather than failing, so they are excluded from this list.
        for claim in ["false", "true", "0", "{\"agentic\":false}"] {
            let json = format!("{{\"environment\":\"dev\",\"claim\":{claim}}}");
            assert!(
                serde_json::from_str::<GetParams>(&json).is_err(),
                "claim {claim} must not deserialize"
            );
        }
        // Unknown string claims parse as Claim::Unknown (not as Agentic).
        for claim in [
            "\"human\"",
            "\"not_agentic\"",
            "\"none\"",
            "\"NONE\"",
            "\"Agentic\"",
            "\"\"",
        ] {
            let json = format!("{{\"environment\":\"dev\",\"claim\":{claim}}}");
            let parsed = serde_json::from_str::<GetParams>(&json)
                .expect("unknown string claim should parse as Unknown");
            assert_eq!(
                parsed.claim,
                Some(Claim::Unknown),
                "claim {claim} should parse as Unknown, not Agentic"
            );
        }
    }

    #[test]
    fn null_claim_means_unstated_not_non_agent() {
        let params: GetParams = serde_json::from_str("{\"environment\":\"dev\",\"claim\":null}")
            .expect("null is the absent case");
        assert_eq!(params.claim, None);
    }

    #[test]
    fn an_unstated_claim_is_omitted_from_the_wire_form() {
        let encoded = serde_json::to_string(&atomic_params("dev")).expect("serialize");
        assert_eq!(encoded, "{\"environment\":\"dev\"}");
    }

    #[test]
    fn get_params_reject_unknown_members() {
        let json = "{\"environment\":\"dev\",\"claimed\":\"agentic\"}";
        assert!(serde_json::from_str::<GetParams>(json).is_err());
    }

    #[test]
    /// Both names are optional on the wire; the daemon refuses a request that names neither as
    /// invalid params (Requirement 10 AC 8), which the dispatch tests cover.
    fn get_params_may_name_a_credential_alone() {
        let params: GetParams =
            serde_json::from_str("{\"credential\":\"login\"}").expect("must deserialize");
        assert_eq!(params.environment, None);
        assert_eq!(params.credential.as_deref(), Some("login"));
    }

    #[test]
    fn an_absent_credential_is_the_profiles_configured_one() {
        let params: GetParams =
            serde_json::from_str("{\"environment\":\"dev\"}").expect("must deserialize");
        assert_eq!(params.credential, None);

        let named: GetParams =
            serde_json::from_str("{\"environment\":\"dev\",\"credential\":\"login\"}")
                .expect("must deserialize");
        assert_eq!(named.credential.as_deref(), Some("login"));
    }

    #[test]
    fn an_absent_scope_means_boundary_scoped_and_is_omitted_from_the_wire_form() {
        let params: GetParams =
            serde_json::from_str("{\"environment\":\"dev\"}").expect("must deserialize");
        assert_eq!(params.scope, None);

        let scoped = GetParams {
            scope: Some(Scope(r#"{"Version":"2012-10-17"}"#.into())),
            ..atomic_params("dev")
        };
        let encoded = serde_json::to_string(&scoped).expect("serialize");
        assert_eq!(
            encoded,
            r#"{"environment":"dev","scope":"{\"Version\":\"2012-10-17\"}"}"#
        );
    }

    /// The text travels as a string so the daemon sees it unparsed; an object is the wrong type.
    #[test]
    fn a_scope_is_a_string_and_an_object_scope_is_refused() {
        let params: GetParams = serde_json::from_str(
            r#"{"credential":"agent-ro","scope":"{\"Effect\":\"Deny\",\"Effect\":\"Allow\"}"}"#,
        )
        .expect("a string scope deserializes");
        assert_eq!(
            params.scope,
            Some(Scope(r#"{"Effect":"Deny","Effect":"Allow"}"#.into()))
        );
        let object = serde_json::from_str::<GetParams>(
            r#"{"credential":"agent-ro","scope":{"Version":"2012-10-17"}}"#,
        );
        assert!(object.is_err());
    }

    #[test]
    fn debug_does_not_leak_a_scope_document() {
        let params = GetParams {
            scope: Some(Scope(r#"{"Resource":"arn:aws:s3:::secret-bucket"}"#.into())),
            ..atomic_params("dev")
        };
        let rendered = format!("{params:?}");
        assert!(!rendered.contains("secret-bucket"), "{rendered}");
        assert!(rendered.contains("Scope(<policy>)"), "{rendered}");
    }

    /// Names that JSON params make reachable for the first time. Under HTTP the
    /// router filtered these incidentally — a path segment cannot hold a `/` or a
    /// newline, and the request line bounded the length.
    const REJECTED_NAMES: [&str; 12] = [
        "",
        "dev\nprofile = admin",
        "dev\u{7}",
        "dev\u{0}",
        "../../etc",
        "a/b",
        "a\\b",
        "..",
        ".hidden",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "café",
        "dev profile",
    ];

    const ACCEPTED_NAMES: [&str; 5] = ["dev", "dev-1", "dev_1", "dev.1", "A0"];

    #[test]
    fn every_name_field_validates_at_deserialize_time() {
        for name in REJECTED_NAMES {
            let encoded = serde_json::to_string(name).expect("serialize");
            for json in [
                format!("{{\"environment\":{encoded}}}"),
                format!("{{\"environment\":\"dev\",\"credential\":{encoded}}}"),
            ] {
                assert!(
                    serde_json::from_str::<GetParams>(&json).is_err(),
                    "must not deserialize: {json}"
                );
            }
            let batch = format!("{{\"environment\":{encoded}}}");
            assert!(
                serde_json::from_str::<GetBatchParams>(&batch).is_err(),
                "must not deserialize: {batch}"
            );
            assert!(
                serde_json::from_str::<ListParams>(&batch).is_err(),
                "must not deserialize: {batch}"
            );
        }

        for name in ACCEPTED_NAMES {
            let json = format!("{{\"environment\":\"{name}\",\"credential\":\"{name}\"}}");
            let params: GetParams =
                serde_json::from_str(&json).unwrap_or_else(|e| panic!("{json}: {e}"));
            assert_eq!(params.environment.as_deref(), Some(name));
            serde_json::from_str::<GetBatchParams>(&format!("{{\"environment\":\"{name}\"}}"))
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            serde_json::from_str::<ListParams>(&format!("{{\"environment\":\"{name}\"}}"))
                .unwrap_or_else(|e| panic!("{name}: {e}"));
        }
    }

    #[test]
    fn an_invalid_name_surfaces_as_invalid_params_without_echoing_the_input() {
        let forged = "dev\n[audit] profile = admin";
        let request = Request::with_params(
            Id::from(1),
            METHOD_CREDENTIAL_GET,
            &serde_json::json!({"environment": forged}),
        )
        .expect("object params");
        let err = request
            .params_as::<GetParams>()
            .expect_err("a forged name must not deserialize");

        assert_eq!(err.code, CODE_INVALID_PARAMS);
        // The whole point: this message is logged, so it must carry the rule and
        // never the value. `validate_name`'s own messages interpolate the name.
        assert!(!err.message.contains("admin"), "{}", err.message);
        assert!(!err.message.contains('\n'), "{}", err.message);
        assert!(err.message.contains("environment: "), "{}", err.message);
        assert!(err.message.contains("max 64 characters"), "{}", err.message);
    }

    #[test]
    fn a_name_at_the_length_limit_is_accepted_and_one_over_is_not() {
        let at_limit = "n".repeat(64);
        let over = "n".repeat(65);
        serde_json::from_str::<GetParams>(&format!("{{\"environment\":\"{at_limit}\"}}"))
            .expect("64 characters is the limit, not one past it");
        assert!(
            serde_json::from_str::<GetParams>(&format!("{{\"environment\":\"{over}\"}}")).is_err(),
            "65 characters must be rejected"
        );
    }

    #[test]
    fn batch_params_name_a_profile_and_nothing_else() {
        let params: GetBatchParams = serde_json::from_str("{\"environment\":\"dev\"}")
            .expect("a profile is the whole subject");
        assert_eq!(params.environment, "dev");
        assert_eq!(
            serde_json::to_string(&params).expect("serialize"),
            "{\"environment\":\"dev\"}"
        );
    }

    #[test]
    fn batch_params_reject_caller_supplied_membership() {
        for smuggled in [
            "{\"environment\":\"dev\",\"credential\":\"login\"}",
            "{\"environment\":\"dev\",\"credentials\":[\"login\"]}",
            "{\"environment\":\"dev\",\"requests\":[{\"environment\":\"dev\"}]}",
            "{\"requests\":[{\"environment\":\"dev\"}]}",
        ] {
            assert!(
                serde_json::from_str::<GetBatchParams>(smuggled).is_err(),
                "membership is credsd's to determine: {smuggled}"
            );
        }
    }

    #[test]
    fn a_batch_requires_a_profile() {
        let request = Request::new(Id::from(1), METHOD_ENVIRONMENT_CREDENTIALS);
        let err = request
            .params_as::<GetBatchParams>()
            .expect_err("profile is required");
        assert_eq!(err.code, CODE_INVALID_PARAMS);
    }

    #[test]
    fn a_batch_result_has_no_per_element_status_and_names_each_credential() {
        let result = GetBatchResult {
            credentials: vec![credential_result()],
        };
        let encoded = serde_json::to_value(&result).expect("serialize");
        let keys: Vec<&String> = encoded.as_object().expect("object").keys().collect();
        assert_eq!(
            keys,
            vec!["credentials"],
            "no room for a partial-success flag"
        );

        let element = encoded["credentials"][0]
            .as_object()
            .expect("element object");
        let mut element_keys: Vec<&str> = element.keys().map(String::as_str).collect();
        element_keys.sort_unstable();
        assert_eq!(
            element_keys,
            ["credential", "expires_at", "material", "provenance"]
        );
        assert_eq!(element["credential"], serde_json::json!("login"));
    }

    #[test]
    fn list_params_accept_an_empty_object() {
        let params: ListParams = serde_json::from_str("{}").expect("all fields are optional");
        assert_eq!(params, ListParams::default());
        assert_eq!(
            serde_json::to_string(&ListParams::default()).expect("serialize"),
            "{}"
        );
    }

    /// The tag filter travels as an object: a string value requires that pair, `null` requires
    /// only the key. It round-trips unchanged, so a client and the daemon agree on what was asked.
    #[test]
    fn list_params_carry_a_tag_filter() {
        let wire = serde_json::json!({ "tags": { "team": "payments", "stage": null } });
        let params: ListParams =
            serde_json::from_value(wire.clone()).expect("a tag filter is a known field");
        assert_eq!(serde_json::to_value(&params).expect("serialize"), wire);
    }

    /// A filter value that is neither a string nor `null` is refused at parse, not read as
    /// key-only.
    #[test]
    fn list_params_refuse_a_non_string_tag_value() {
        for bad in [
            serde_json::json!(1),
            serde_json::json!(true),
            serde_json::json!(["x"]),
            serde_json::json!({}),
        ] {
            let wire = serde_json::json!({ "tags": { "team": bad } });
            let err = serde_json::from_value::<ListParams>(wire)
                .expect_err("non-string tag value accepted")
                .to_string();
            assert!(
                !err.contains("unknown field"),
                "refused for the wrong reason: {err}"
            );
        }
    }

    #[test]
    fn a_manifest_entry_carries_every_datum_a_shim_needs_and_no_material() {
        let manifest = ProfileManifest {
            environment: "dev".into(),
            credentials: vec![entry()],
            projection: Projection::default(),
        };
        let encoded = serde_json::to_value(&manifest).expect("serialize");
        let manifest_entry = &encoded["credentials"][0];
        let mut keys: Vec<&str> = manifest_entry
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["credential", "default", "kind", "source", "status"],
            "a field added here has to justify itself against Requirement 6 AC 2"
        );
        assert_eq!(
            manifest_entry,
            &serde_json::json!({
                "credential": "login",
                "kind": "session_credentials",
                "source": "aws_idc_sso",
                "status": "active",
                "default": true,
            })
        );

        // Requirement 6 AC 2, stated as a property rather than left implicit in
        // the exact shape above. Asserted on keys rather than on rendered text
        // because a kind or status *value* may legitimately contain "token".
        let object = manifest_entry.as_object().expect("object");
        for material_bearing in ["material", "access_key_id", "secret_access_key", "token"] {
            assert!(
                !object.contains_key(material_bearing),
                "{material_bearing} in {manifest_entry}"
            );
        }
    }

    /// The published contract names every field a list row carries, so a client generated from it
    /// knows them all and a strict one does not reject the row.
    #[test]
    fn the_contract_names_every_list_row_field() {
        let doc: serde_json::Value =
            serde_json::from_str(include_str!("../../../../docs/api/openrpc.json"))
                .expect("the contract parses");
        // `credential/list` reads `environment` as a credential name, so a row never carries one.
        let row = serde_json::to_value(CredentialSummary {
            environment: None,
            credential: "login".into(),
            kind: CredentialType::SessionCredentials,
            source: CredentialSourceType::AwsIdcSso,
            status: SessionStatus::Active,
            tags: Default::default(),
        })
        .expect("serialize");
        let schema = &doc["components"]["schemas"]["CredentialSummary"]["properties"];
        let documented = schema.as_object().expect("properties");
        for field in row.as_object().expect("object").keys() {
            assert!(
                documented.contains_key(field),
                "{field} is missing from the contract"
            );
        }
    }

    /// The contract's `CredentialSourceType` lists every value a row can carry, `unsupported`
    /// included: `credential/list` emits it for a source this build has no provider for.
    #[test]
    fn the_contract_names_every_source_type() {
        let doc: serde_json::Value =
            serde_json::from_str(include_str!("../../../../docs/api/openrpc.json"))
                .expect("the contract parses");
        let documented = doc["components"]["schemas"]["CredentialSourceType"]["enum"]
            .as_array()
            .expect("enum");
        use CredentialSourceType as T;
        let all = [
            T::AwsIdcSso,
            T::AwsIamUser,
            T::AwsRolesAnywhere,
            T::AwsWebIdentity,
            T::AwsLogin,
            T::Jwt,
            T::Oauth,
            T::JwtBearer,
            T::StaticSecret,
            T::Unsupported,
        ];
        // A new variant fails to compile here until it is added to `all` above.
        for source in all {
            match source {
                T::AwsIdcSso
                | T::AwsIamUser
                | T::AwsRolesAnywhere
                | T::AwsWebIdentity
                | T::AwsLogin
                | T::Jwt
                | T::Oauth
                | T::JwtBearer
                | T::StaticSecret
                | T::Unsupported => {}
            }
            let wire = serde_json::to_value(source).expect("serialize");
            assert!(
                documented.contains(&wire),
                "{wire} is missing from the contract"
            );
        }
    }

    /// A row from a daemon that predates `source` and `tags` still decodes, so a newer client
    /// lists rather than failing on a daemon that has not restarted yet.
    #[test]
    fn a_row_without_source_or_tags_still_decodes() {
        let row: CredentialSummary = serde_json::from_value(serde_json::json!({
            "credential": "login",
            "kind": "session_credentials",
            "status": "active",
        }))
        .expect("a row from an older daemon decodes");
        assert_eq!(row.source, CredentialSourceType::Unsupported);
        assert!(row.tags.is_empty());
    }

    #[test]
    fn enumeration_carries_only_name_kind_source_status_and_tags() {
        let unfiltered = ListResult {
            credentials: vec![CredentialSummary {
                environment: None,
                credential: "login".into(),
                kind: CredentialType::SessionCredentials,
                source: CredentialSourceType::AwsIdcSso,
                status: SessionStatus::Active,
                tags: Default::default(),
            }],
        };
        let encoded = serde_json::to_value(&unfiltered).expect("serialize");
        let summary = encoded["credentials"][0].as_object().expect("object");
        let mut keys: Vec<&str> = summary.keys().map(String::as_str).collect();
        keys.sort_unstable();
        // An unfiltered row names no environment: a credential is listed once whether or not one
        // composes it (credential-retrieval-api Requirement 16 AC 4).
        // `tags` is always present, `{}` when the credential has none, so a row's shape does not
        // depend on its content.
        assert_eq!(keys, ["credential", "kind", "source", "status", "tags"]);

        // Requirement 13 AC 4 caps this method at name, kind, source type, status, and tags. These
        // are the fields the manifest carries and enumeration must not.
        for manifest_only in ["default", "projection", "region", "env_var"] {
            assert!(
                !summary.contains_key(manifest_only),
                "{manifest_only} must not reach the enumeration"
            );
        }
    }

    /// A row's tags survive the wire exactly, so a client can show what it filtered on.
    #[test]
    fn a_list_row_carries_its_tags() {
        let wire = serde_json::json!({
            "credential": "login",
            "kind": "session_credentials",
            "source": "aws_idc_sso",
            "status": "active",
            "tags": { "stage": "prod", "team": "payments" },
        });
        let row: CredentialSummary = serde_json::from_value(wire.clone()).expect("parse");
        assert_eq!(serde_json::to_value(&row).expect("serialize"), wire);
    }

    #[test]
    fn the_projection_carries_profile_config_and_not_the_authorization_input() {
        let manifest = ProfileManifest {
            environment: "dev".into(),
            credentials: vec![entry()],
            projection: Projection {
                projections: Default::default(),
                region: Some("us-west-2".into()),
                sdk: Some(crate::config::SdkSettings {
                    endpoint_url: Some("https://example.invalid".into()),
                    ..Default::default()
                }),
                cli: None,
            },
        };
        let encoded = serde_json::to_value(&manifest).expect("serialize");
        assert_eq!(
            encoded["projection"]["region"],
            serde_json::json!("us-west-2")
        );
        assert_eq!(
            encoded["projection"]["sdk"]["endpoint_url"],
            serde_json::json!("https://example.invalid")
        );
        // Absent options are omitted, so a shim distinguishes "unset" from "empty"
        // without a sentinel, and the ~20 SDK/CLI knobs cost nothing when unused.
        let projection = encoded["projection"].as_object().expect("object");
        assert!(!projection.contains_key("cli"));
        // An authorization input, not a projection one: disclosing it would tell a
        // caller how it is about to be classified.
        assert!(!projection.contains_key("identity_type"));

        let empty = serde_json::to_string(&Projection::default()).expect("serialize");
        assert_eq!(empty, "{}");
    }

    #[test]
    fn describe_requires_a_profile_and_rejects_unknown_members() {
        let params: DescribeParams =
            serde_json::from_str("{\"environment\":\"dev\"}").expect("profile alone is valid");
        assert_eq!(params.environment, "dev");
        assert!(serde_json::from_str::<DescribeParams>("{}").is_err());
        assert!(
            serde_json::from_str::<DescribeParams>(
                "{\"environment\":\"dev\",\"credential\":\"x\"}"
            )
            .is_err(),
            "the manifest has no credential selector to smuggle membership through"
        );
        assert!(
            serde_json::from_str::<DescribeParams>("{\"environment\":\"../etc\"}").is_err(),
            "names are validated at deserialize time"
        );
    }

    #[test]
    fn the_kind_vocabulary_is_shared_between_manifest_and_material() {
        let kind = serde_json::to_value(CredentialType::SessionCredentials).expect("serialize");
        let material = serde_json::to_value(credential_result()).expect("serialize");
        assert_eq!(
            material["material"]["type"], kind,
            "a consumer must not get two names for one kind"
        );
        assert_eq!(kind, serde_json::json!("session_credentials"));
        assert_eq!(
            serde_json::to_value(CredentialType::AccessToken).expect("serialize"),
            serde_json::json!("access_token")
        );
    }

    #[test]
    fn source_types_mirror_the_config_variants_and_degrade_on_an_unknown_one() {
        // snake_case, deliberately *not* `CredentialSource`'s kebab-case tags: the
        // variants are mirrored, the spelling is this protocol's. See the type's docs.
        for (source, wire) in [
            (CredentialSourceType::AwsIdcSso, "\"aws_idc_sso\""),
            (CredentialSourceType::AwsIamUser, "\"aws_iam_user\""),
            (
                CredentialSourceType::AwsRolesAnywhere,
                "\"aws_roles_anywhere\"",
            ),
            (CredentialSourceType::Unsupported, "\"unsupported\""),
        ] {
            assert_eq!(serde_json::to_string(&source).expect("serialize"), wire);
        }
        let future: CredentialSourceType = serde_json::from_str("\"some-future-source\"")
            .expect("an unknown source must not fail");
        assert_eq!(future, CredentialSourceType::Unsupported);
    }

    #[test]
    fn session_status_preserves_all_nine_states() {
        let states = [
            (SessionStatus::Active, "\"active\""),
            (SessionStatus::Expiring, "\"expiring\""),
            (SessionStatus::Expired, "\"expired\""),
            (SessionStatus::NoSession, "\"no_session\""),
            (SessionStatus::Corrupt, "\"corrupt\""),
            (SessionStatus::Unreadable, "\"unreadable\""),
            (SessionStatus::DecryptFailed, "\"decrypt_failed\""),
            (SessionStatus::Unknown, "\"unknown\""),
            (SessionStatus::SignInRequired, "\"sign_in_required\""),
        ];
        for (status, wire) in states {
            assert_eq!(serde_json::to_string(&status).expect("serialize"), wire);
            let decoded: SessionStatus = serde_json::from_str(wire).expect("round trip");
            assert_eq!(decoded, status);
        }
        // The count is the assertion: `credential_status` distinguishes nine
        // states, and dropping one here would silently collapse two operator
        // actions into one.
        assert_eq!(states.len(), 9);
    }

    #[test]
    fn provenance_distinguishes_shared_material_from_minted_material() {
        for (provenance, wire) in [
            (Provenance::CachedShared, "\"cached_shared\""),
            (Provenance::MintedForRequest, "\"minted_for_request\""),
        ] {
            assert_eq!(serde_json::to_string(&provenance).expect("serialize"), wire);
        }
        let encoded = serde_json::to_string(&credential_result()).expect("serialize");
        assert!(
            encoded.contains("\"provenance\":\"cached_shared\""),
            "{encoded}"
        );
    }

    #[test]
    fn a_result_without_provenance_is_rejected() {
        let json = "{\"credential\":\"login\",\"material\":{\"type\":\"session_credentials\",\"access_key_id\":\"a\",\"secret_access_key\":\"b\",\"session_token\":\"c\"},\"expires_at\":\"2027-01-01T00:00:00Z\"}";
        assert!(
            serde_json::from_str::<CredentialResult>(json).is_err(),
            "provenance is not optional: a consumer must not have to assume it"
        );
    }

    #[test]
    fn unknown_material_tag_is_rejected_by_name() {
        let json = "{\"credential\":\"login\",\"material\":{\"type\":\"gcp_token\",\"access_key_id\":\"a\",\"secret_access_key\":\"b\",\"session_token\":\"c\"},\"expires_at\":\"2027-01-01T00:00:00Z\",\"provenance\":\"cached_shared\"}";
        let err =
            serde_json::from_str::<CredentialResult>(json).expect_err("unknown tag must fail");
        let message = err.to_string();
        assert!(message.contains("gcp_token"), "{message}");
        assert!(message.contains("session_credentials"), "{message}");
    }

    #[test]
    fn material_without_a_tag_is_rejected() {
        let json = "{\"credential\":\"login\",\"material\":{\"access_key_id\":\"a\",\"secret_access_key\":\"b\",\"session_token\":\"c\"},\"expires_at\":\"2027-01-01T00:00:00Z\",\"provenance\":\"cached_shared\"}";
        assert!(serde_json::from_str::<CredentialResult>(json).is_err());
    }

    /// Every material variant, through every wrapper that could render one. A new variant that
    /// forgot its `Debug` arm derives one that prints the secret, so the loop is over variants
    /// rather than over one representative.
    #[test]
    fn debug_does_not_leak_secret_material() {
        for build in [credential_result, token_result] {
            let result = build();
            for rendered in [
                format!("{result:?}"),
                format!("{:?}", result.material),
                format!("{:?}", Response::success(Id::from(1), build())),
                format!("{:#?}", build()),
                format!(
                    "{:?}",
                    GetBatchResult {
                        credentials: vec![build()]
                    }
                ),
            ] {
                assert!(!rendered.contains(SECRET_KEY), "{rendered}");
                assert!(!rendered.contains(SESSION_TOKEN), "{rendered}");
                assert!(!rendered.contains(BEARER_TOKEN), "{rendered}");
                assert!(!rendered.contains("AKIAIOSFODNN7EXAMPLE"), "{rendered}");
                assert!(rendered.contains("redacted"), "{rendered}");
            }
        }
    }

    #[test]
    fn jwt_bearer_params_do_not_disclose_the_token() {
        const JWT: &str = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1IiwiZXhwIjo5OTk5OTk5OTk5fQ.sig";

        let bootstrap = ProviderParamsJwt {
            jwt: JWT.into(),
            env_var: Some("GITHUB_TOKEN".into()),
            identity_type: Some("automation".into()),
        };
        for rendered in [format!("{bootstrap:?}"), format!("{bootstrap:#?}")] {
            assert!(
                !rendered.contains(JWT),
                "bootstrap params leak the JWT: {rendered}"
            );
            assert!(rendered.contains("redacted"), "{rendered}");
            assert!(rendered.contains("GITHUB_TOKEN"), "{rendered}");
        }
    }

    #[test]
    fn zeroize_clears_material_but_keeps_the_credential_name() {
        for build in [credential_result, token_result] {
            let mut result = build();
            result.zeroize();
            assert_eq!(result.credential, "login");
            match &result.material {
                Material::SessionCredentials {
                    access_key_id,
                    secret_access_key,
                    session_token,
                } => {
                    assert!(access_key_id.is_empty());
                    assert!(secret_access_key.is_empty());
                    assert!(session_token.is_empty());
                }
                // `token_type` is deliberately `zeroize(skip)`: it is the public
                // `Authorization` scheme, not secret, and a consumer needs it after the token
                // has been scrubbed to report what it was holding.
                Material::AccessToken { token, token_type } => {
                    assert!(token.is_empty());
                    assert_eq!(token_type, "Bearer");
                }
            }
        }
    }

    #[test]
    fn import_profile_redacts_and_zeroizes_its_secret() {
        const SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let mut profile = ImportProfile {
            name: "work".into(),
            access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_access_key: SECRET.into(),
            region: "us-east-1".into(),
            identity_type: None,
        };
        for rendered in [format!("{profile:?}"), format!("{profile:#?}")] {
            assert!(!rendered.contains(SECRET), "leaked secret: {rendered}");
            assert!(rendered.contains("redacted"), "{rendered}");
            assert!(rendered.contains("work"), "{rendered}");
        }
        // One credential's fields round-trip flat, dry_run defaults to false, and the params
        // Debug (which delegates to the redacting ImportProfile Debug) does not leak the secret.
        let json = format!(
            "{{\"credential\":\"work\",\"access_key_id\":\"a\",\"secret_access_key\":\"{SECRET}\",\"region\":\"us-east-1\"}}"
        );
        let params: ImportParams = serde_json::from_str(&json).expect("decode");
        assert!(!params.dry_run);
        assert_eq!(params.profile.name, "work");
        // The array form is gone: a batch of profiles is not a credential.
        assert!(serde_json::from_str::<ImportParams>(
            "{\"profiles\":[{\"credential\":\"work\",\"access_key_id\":\"a\",\"secret_access_key\":\"s\",\"region\":\"r\"}]}"
        )
        .is_err());
        assert!(
            !format!("{params:?}").contains(SECRET),
            "params Debug leaked secret"
        );

        profile.zeroize();
        assert!(profile.secret_access_key.is_empty());
        assert_eq!(profile.name, "work", "name is not secret and is preserved");
    }

    #[test]
    fn import_status_wire_spellings_are_snake_case() {
        for (status, wire) in [
            (ImportStatus::Imported, "\"imported\""),
            (ImportStatus::Skipped, "\"skipped\""),
            (ImportStatus::WouldImport, "\"would_import\""),
            (ImportStatus::WouldSkip, "\"would_skip\""),
        ] {
            assert_eq!(serde_json::to_string(&status).expect("serialize"), wire);
        }
    }

    #[test]
    fn health_result_reports_protocol_one_and_the_crate_version() {
        let health = HealthResult::default();
        assert_eq!(health.protocol, 1);
        assert_eq!(health.version, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn with_params_builds_an_object_and_round_trips_through_params_as() {
        let params = GetParams {
            credential: Some("login".into()),
            account_id: None,
            role_name: None,
            claim: Some(Claim::Agentic),
            request_id: Some("corr-1".into()),
            ..atomic_params("dev")
        };
        let request = Request::with_params(Id::from(1), METHOD_CREDENTIAL_GET, &params)
            .expect("object params");
        assert_eq!(request.params_as::<GetParams>().expect("decode"), params);
    }
}
