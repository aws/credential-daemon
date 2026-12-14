//! Credential source definitions (`credentials.toml`) and their data directories.
//!
//! A credential source is everything needed to resolve one credential, independent of any
//! env that consumes it. Envs in `config.toml` name a source; several may name the
//! same one, so a single login serves all of them.
//!
//! Distinct from [`crate::credentials`], which models a *resolved* credential — the
//! short-lived material a source produces.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use toml_edit::{DocumentMut, Item};

use super::{
    load_document, platform, read_if_present, warn_if_permissive, write_config_file,
    AwsLoginConfig, AwsWebIdentityConfig, IamUserConfig, JwtBearerConfig, JwtConfig, OauthConfig,
    RolesAnywhereConfig, SsoConfig, StaticSecretConfig,
};
use crate::error::{DaemonError, Result};
use crate::rpc::CredentialSourceType;
use crate::tags::Tags;

/// Every field required to resolve one credential, tagged by source type.
///
/// Requiredness is structural rather than validated: a `type = "aws-idc-sso"` entry missing
/// `account_id` fails to parse with a message naming the field.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum CredentialSource {
    AwsIdcSso(SsoConfig),
    /// A long-term IAM key brokered into short-lived session credentials.
    AwsIamUser(IamUserConfig),
    /// An X.509 certificate + private key exchanged for credentials via IAM Roles Anywhere.
    AwsRolesAnywhere(RolesAnywhereConfig),
    /// An OAuth2 login (auth-code + PKCE, optional DPoP) federated to AWS credentials.
    #[serde(rename = "aws-web-identity")]
    AwsWebIdentity(AwsWebIdentityConfig),
    /// An AWS Sign-In login (`aws login`) federated straight to AWS credentials.
    AwsLogin(AwsLoginConfig),
    /// A bearer JWT held on credsd's behalf and served as the credential itself.
    Jwt(JwtConfig),
    /// A pre-issued opaque secret the user already holds, served verbatim. Structurally the
    /// `Jwt` family — seal and serve, nothing exchanged — minus a parseable lifetime.
    StaticSecret(StaticSecretConfig),
    /// An OAuth 2.0 client-credentials (2LO) token endpoint — machine-to-machine, no user
    /// interaction required. The client secret is NOT in `credentials.toml`; it is sealed to
    /// `oauth_client_secret.enc` by bootstrap and unsealed at renew time.
    Oauth(OauthConfig),
    /// OAuth 2.0 JWT Bearer grant (RFC 7523): exchange a locally-held assertion JWT for an
    /// access token. The assertion file is re-read on each refresh. No provider yet; the
    /// variant is here so that a forward-looking entry parses cleanly.
    JwtBearer(JwtBearerConfig),
    /// A source type with no provider implemented yet. Unknown tags parse to this
    /// instead of failing, so one forward-looking entry cannot make the whole file
    /// unloadable and take every unrelated env down with it.
    #[serde(other)]
    Unsupported,
}

impl CredentialSource {
    pub fn type_name(&self) -> &'static str {
        self.source_type().as_str()
    }

    /// This source's wire discriminant — the configuration stripped off, leaving only which
    /// kind of source it is. The one place the two vocabularies are mapped onto each other, so
    /// a new `CredentialSource` variant cannot be added without confronting its wire spelling.
    pub fn source_type(&self) -> CredentialSourceType {
        match self {
            Self::AwsIdcSso(_) => CredentialSourceType::AwsIdcSso,
            Self::AwsIamUser(_) => CredentialSourceType::AwsIamUser,
            Self::AwsRolesAnywhere(_) => CredentialSourceType::AwsRolesAnywhere,
            Self::AwsWebIdentity(_) => CredentialSourceType::AwsWebIdentity,
            Self::AwsLogin(_) => CredentialSourceType::AwsLogin,
            Self::Jwt(_) => CredentialSourceType::Jwt,
            Self::StaticSecret(_) => CredentialSourceType::StaticSecret,
            Self::Oauth(_) => CredentialSourceType::Oauth,
            Self::JwtBearer(_) => CredentialSourceType::JwtBearer,
            Self::Unsupported => CredentialSourceType::Unsupported,
        }
    }

    /// The kind of credential this source resolves to — the manifest's per-entry discriminant.
    ///
    /// Every AWS-facing source mints session credentials; a `jwt` source serves the token itself.
    /// Computed from the full source, not the discriminant, because a source's kind can depend on
    /// its configuration.
    pub fn served_kind(&self) -> crate::rpc::CredentialType {
        use crate::rpc::CredentialType;
        match self {
            Self::Jwt(_) | Self::Oauth(_) | Self::JwtBearer(_) | Self::StaticSecret(_) => {
                CredentialType::AccessToken
            }
            _ => CredentialType::SessionCredentials,
        }
    }

    /// The region whose STS endpoint takes this source's scope layers, or `None` for a source that
    /// cannot be scoped (`scoped-credentials` Terminology, design Decision 7). Every scopable
    /// source names its region, so there is no default.
    pub fn scope_region(&self) -> Option<String> {
        match self {
            Self::AwsIdcSso(c) => Some(c.sso_region.clone()),
            Self::AwsIamUser(c) => Some(c.region.clone()),
            Self::AwsRolesAnywhere(c) => c.region.clone().or_else(|| {
                c.trust_anchor_arn
                    .split(':')
                    .nth(3)
                    .filter(|r| !r.is_empty())
                    .map(str::to_owned)
            }),
            Self::AwsWebIdentity(c) => Some(c.region.clone()),
            Self::AwsLogin(c) => Some(c.region.clone()),
            Self::Jwt(_)
            | Self::StaticSecret(_)
            | Self::Oauth(_)
            | Self::JwtBearer(_)
            | Self::Unsupported => None,
        }
    }

    /// The environment variable a token-form credential asks to be exported as, if it named one.
    /// `None` for AWS-profile sources (they are not env-var projected) and for a token source that
    /// left the variable to the default.
    pub fn env_var(&self) -> Option<&str> {
        match self {
            Self::Jwt(c) => c.env_var.as_deref(),
            Self::StaticSecret(c) => c.env_var.as_deref(),
            _ => None,
        }
    }

    /// The projections this source can take, most-preferred first.
    ///
    /// Delegated to [`crate::projection::supported`], keyed on the discriminant: a client
    /// resolving from a `profile/describe` manifest has only the discriminant, and a second copy
    /// of the mapping here is how the two would come to disagree about what a source can take.
    pub fn supported_projections(&self) -> &'static [crate::projection::ProjectionType] {
        crate::projection::supported(self.source_type())
    }

    /// The identity classification of this credential — who it is *for*. Unclassified sources
    /// (including `Unsupported`) default to `Human` so an unknown credential never masquerades
    /// as a more-restricted one.
    pub fn identity_type(&self) -> crate::config::IdentityType {
        match self {
            Self::AwsIdcSso(c) => c.identity_type,
            Self::AwsIamUser(c) => c.identity_type,
            Self::AwsRolesAnywhere(c) => c.identity_type,
            Self::AwsWebIdentity(c) => c.identity_type,
            Self::AwsLogin(c) => c.identity_type,
            Self::Jwt(c) => c.identity_type,
            Self::StaticSecret(c) => c.identity_type,
            Self::Oauth(c) => c.identity_type,
            Self::JwtBearer(c) => c.identity_type,
            Self::Unsupported => crate::config::IdentityType::default(),
        }
    }

    /// Set who this credential is *for*. The credential owns its `identity_type`; no environment
    /// carries it on the credential's behalf (credential-retrieval-api Requirement 2, amended).
    /// No-op on `Unsupported`, which has no field to hold it.
    pub fn set_identity_type(&mut self, identity_type: crate::config::IdentityType) {
        match self {
            Self::AwsIdcSso(c) => c.identity_type = identity_type,
            Self::AwsIamUser(c) => c.identity_type = identity_type,
            Self::AwsRolesAnywhere(c) => c.identity_type = identity_type,
            Self::AwsWebIdentity(c) => c.identity_type = identity_type,
            Self::AwsLogin(c) => c.identity_type = identity_type,
            Self::Jwt(c) => c.identity_type = identity_type,
            Self::StaticSecret(c) => c.identity_type = identity_type,
            Self::Oauth(c) => c.identity_type = identity_type,
            Self::JwtBearer(c) => c.identity_type = identity_type,
            Self::Unsupported => {}
        }
    }

    /// The projection used when no level declares one — the first supported projection.
    pub fn default_projection(&self) -> Option<crate::projection::ProjectionType> {
        crate::projection::default_projection(self.source_type())
    }
}

pub type CredentialSources = HashMap<String, CredentialSource>;

pub fn credentials_path() -> PathBuf {
    platform::config_dir().join("credentials.toml")
}

/// The directory holding a credential's encrypted artifacts.
///
/// `credential` becomes a path component, so callers must have passed it through
/// [`validate_name`] first. Every entry point does: the CLI on its arguments, and
/// [`load`] on every key it reads.
pub fn credential_data_dir(credential: &str) -> PathBuf {
    platform::data_dir().join("credentials").join(credential)
}

pub fn load() -> Result<CredentialSources> {
    load_from(&credentials_path())
}

/// Load credentials from an explicit path (used for per-caller scoped loading).
pub fn load_from(path: &std::path::Path) -> Result<CredentialSources> {
    load_entries_from(path).map(sources)
}

/// [`load_from`] keeping each entry's tags.
pub fn load_entries_from(path: &std::path::Path) -> Result<CredentialEntries> {
    let Some(content) = super::read_if_present(path)? else {
        return Ok(CredentialEntries::new());
    };
    warn_if_permissive(path);
    parse_entries(&content, |e| {
        DaemonError::config(format!(
            "{}: parse error at {}",
            path.display(),
            super::located(e.span(), &content)
        ))
    })
}

/// Parse `content` as a `credentials.toml`. The text form of [`load_from`], for a caller that
/// already holds the bytes it verified and must not read the file a second time to validate
/// against them.
pub fn from_text(content: &str) -> Result<CredentialSources> {
    entries_from_text(content).map(sources)
}

/// [`from_text`] keeping each entry's tags.
pub fn entries_from_text(content: &str) -> Result<CredentialEntries> {
    parse_entries(content, |e| {
        DaemonError::config(format!("failed to parse credentials: {}", e))
    })
}

/// Insert or update a credential, preserving comments and formatting.
pub fn upsert_credential(name: &str, entry: &CredentialSource) -> Result<()> {
    validate_name(name)?;
    let path = credentials_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut doc = load_document(&path)?;
    upsert_in_doc(&mut doc, name, entry, None)?;
    write_config_file(&path, &doc.to_string())
}

/// Path-parameterized variant of [`upsert_credential`] for daemon-side, caller-scoped writes.
///
/// The daemon writes to `callers/<uid>/credentials.toml` rather than the global path, so the
/// human-uid caller root is isolated from the daemon's own global state. No cross-file
/// validation is performed here: the caller is responsible for writing the credential before
/// the env that references it (orphan credentials are harmless; an env referencing a missing
/// credential is not).
pub fn upsert_credential_at(
    credentials_path: &std::path::Path,
    name: &str,
    entry: &CredentialSource,
) -> Result<()> {
    validate_name(name)?;
    if let Some(parent) = credentials_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let path = credentials_path.to_path_buf();
    let mut doc = load_document(&path)?;
    upsert_in_doc(&mut doc, name, entry, None)?;
    write_config_file(&path, &doc.to_string())
}

/// Insert or update credential `name` in `checked`, the bytes the caller verified, and write the
/// result to `credentials_path`. Returns the written text. Edits `checked`, not a fresh read: the
/// caller confirms the file still holds `checked` before calling, and this function does not
/// re-verify it.
///
/// `tags` replaces the entry's tag set when given and keeps it when `None`.
pub fn upsert_credential_in(
    credentials_path: &std::path::Path,
    checked: &str,
    name: &str,
    entry: &CredentialSource,
    tags: Option<&Tags>,
    boundary: Option<&crate::policy::PolicyDocument>,
) -> Result<String> {
    validate_name(name)?;
    if let Some(parent) = credentials_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut doc = checked
        .parse::<DocumentMut>()
        .map_err(|e| DaemonError::config(format!("failed to parse credentials: {}", e)))?;
    upsert_in_doc(&mut doc, name, entry, tags)?;
    // A boundary the request names replaces the stored one; none named keeps it (2.8).
    if let (Some(boundary), Some(table)) =
        (boundary, doc.get_mut(name).and_then(Item::as_table_mut))
    {
        set_boundary(table, Some(boundary));
    }
    let written = doc.to_string();
    write_config_file(credentials_path, &written)?;
    Ok(written)
}

/// One `credentials.toml` entry: its tags beside the source they describe.
///
/// `tags` is consumed here before the rest of the table reaches the source, so a source that
/// denies unknown fields still refuses a stray key and never sees `tags`. No
/// `deny_unknown_fields` on this wrapper: the source decides what else its table may hold.
#[derive(Debug, Clone, Deserialize)]
pub struct TaggedSource {
    #[serde(default)]
    pub tags: Tags,
    /// The boundary policy's text as the file holds it (`scoped-credentials` Requirement 2.1).
    /// Consumed here, like `tags`, so no source sees it; [`TaggedSource::boundary`] judges it.
    #[serde(default)]
    pub boundary_policy: Option<String>,
    #[serde(flatten)]
    pub source: CredentialSource,
}

impl TaggedSource {
    /// The entry's boundary, `None` when it has none. `Err` makes this entry alone invalid
    /// (`scoped-credentials` Requirement 2.2, `drift-detection` 1.10): its text is not a policy,
    /// or its source cannot carry one. Never ignored, since that would serve a credential its
    /// owner believes is bounded without the boundary.
    pub fn boundary(&self) -> Option<std::result::Result<crate::policy::PolicyDocument, String>> {
        let text = self.boundary_policy.as_deref()?;
        Some(if self.source.scope_region().is_none() {
            Err(format!(
                "a {} credential cannot carry a boundary_policy; only AWS session credentials can",
                self.source.type_name()
            ))
        } else {
            crate::policy::PolicyDocument::parse(text).map_err(|r| format!("boundary_policy {r}"))
        })
    }
}

/// Every `credentials.toml` entry by name, tags included.
pub type CredentialEntries = HashMap<String, TaggedSource>;

/// Parses `content`, then checks every name; a parse error is worded by `parse_error`. Tags are
/// left as written: a tag that breaks the grammar is an invalid config, refused by
/// [`check_tags`], not a file that fails to parse, so its snapshot can still be checked.
fn parse_entries(
    content: &str,
    parse_error: impl FnOnce(toml::de::Error) -> DaemonError,
) -> Result<CredentialEntries> {
    let entries: CredentialEntries = toml::from_str(content).map_err(parse_error)?;
    entries.keys().try_for_each(|name| validate_name(name))?;
    Ok(entries)
}

/// Folds every entry's tag keys to lowercase and checks them against the tag grammar. The error
/// names the credential and the key, never the value.
pub fn check_tags(entries: &mut CredentialEntries) -> Result<()> {
    for (name, entry) in entries {
        let named =
            |e: DaemonError| DaemonError::config(format!("credential '{name}': {}", e.detail()));
        entry.tags = crate::tags::normalize(std::mem::take(&mut entry.tags)).map_err(named)?;
    }
    Ok(())
}

/// `entries` without their tags: what config validation reads.
pub fn sources(entries: CredentialEntries) -> CredentialSources {
    entries.into_iter().map(|(n, e)| (n, e.source)).collect()
}

/// Parse credentials text keeping each entry's tags as written, validating names.
pub fn parse_tagged(content: &str) -> Result<CredentialEntries> {
    parse_entries(content, |e| {
        DaemonError::config(format!(
            "failed to parse credentials: parse error at {}",
            super::located(e.span(), content)
        ))
    })
}

/// Parse credentials text, validating every name as `load_from` does.
pub fn parse_sources(content: &str) -> Result<CredentialSources> {
    parse_tagged(content).map(sources)
}

/// Remove credential `name` from `checked`, the bytes the caller verified, and write the result
/// to `credentials_path`. Returns the written text, or `None` (writing nothing) when there was no
/// such credential. Refuses, leaving the file as it is, when the file no longer holds `checked`
/// immediately before the write. The check narrows the window for a same-uid edit to the time
/// between the read and the write; it does not close it.
///
/// `before_write` sees the exact text about to be written. A failure there leaves the file as it
/// was, so a caller can seal state for the new text before the file changes. When the write
/// fails after that, `before_write` runs again with `checked` to put the seal back in step with
/// the file, so a retry of the same removal succeeds normally. If that rollback also fails, the
/// seal is left ahead of the file and every retry is refused as drift; `creds revalidate` recovers
/// it.
pub fn remove_credential_from(
    credentials_path: &std::path::Path,
    checked: &str,
    name: &str,
    before_write: impl FnMut(&str) -> Result<()>,
) -> Result<Option<String>> {
    remove_credential_with(
        credentials_path,
        checked,
        name,
        before_write,
        write_config_file,
    )
}

/// [`remove_credential_from`] with the file write injectable, so a test can fail the write
/// without depending on the caller's uid or permissions.
fn remove_credential_with(
    credentials_path: &std::path::Path,
    checked: &str,
    name: &str,
    before_write: impl FnMut(&str) -> Result<()>,
    write: impl FnOnce(&std::path::Path, &str) -> Result<()>,
) -> Result<Option<String>> {
    edit_credentials_with(
        credentials_path,
        checked,
        |doc| doc.remove(name).is_some(),
        before_write,
        write,
    )
}

/// Replace credential `name`'s tag set in `checked` with `tags` and write the result, under the
/// same checked-bytes, seal-first, roll-back contract as [`remove_credential_from`]. `None`
/// (writing nothing) when there is no such credential.
pub fn set_tags_from(
    credentials_path: &std::path::Path,
    checked: &str,
    name: &str,
    tags: &Tags,
    before_write: impl FnMut(&str) -> Result<()>,
) -> Result<Option<String>> {
    edit_credentials_with(
        credentials_path,
        checked,
        |doc| match doc.get_mut(name).and_then(Item::as_table_mut) {
            Some(table) => {
                set_tags(table, tags);
                true
            }
            None => false,
        },
        before_write,
        write_config_file,
    )
}

/// Applies `edit` to `checked` and writes the result; `edit` returning false writes nothing.
fn edit_credentials_with(
    credentials_path: &std::path::Path,
    checked: &str,
    edit: impl FnOnce(&mut DocumentMut) -> bool,
    mut before_write: impl FnMut(&str) -> Result<()>,
    write: impl FnOnce(&std::path::Path, &str) -> Result<()>,
) -> Result<Option<String>> {
    let mut doc = checked.parse::<DocumentMut>().map_err(|e| {
        DaemonError::config(format!(
            "failed to parse credentials: parse error at {}",
            super::located(e.span(), checked)
        ))
    })?;
    if !edit(&mut doc) {
        return Ok(None);
    }
    let written = doc.to_string();
    before_write(&written)?;
    let write = read_if_present(credentials_path).and_then(|on_disk| {
        if on_disk.as_deref() == Some(checked) {
            write(credentials_path, &written)
        } else {
            Err(DaemonError::config(
                "credentials changed after they were checked; nothing was written",
            ))
        }
    });
    if let Err(err) = write {
        return Err(match before_write(checked) {
            Ok(()) => err,
            Err(rollback) => DaemonError::config(format!(
                "{}; the snapshot rollback also failed: {}",
                err.detail(),
                rollback.detail()
            )),
        });
    }
    Ok(Some(written))
}

/// Insert or update a credential in a document (testable without filesystem).
///
/// Replaces the entry's keys when it already exists, so keys owned by a previous source
/// type — including any stale secret material — do not linger after a re-bootstrap.
/// Comments and unrelated entries elsewhere in the document are left untouched. `tags` replaces
/// the entry's tag set when given; `None` keeps whatever set the entry had.
fn upsert_in_doc(
    doc: &mut DocumentMut,
    name: &str,
    entry: &CredentialSource,
    tags: Option<&Tags>,
) -> Result<()> {
    // `#[serde(other)]` governs deserialization only, so this variant serializes happily to
    // `type = "unsupported"` — an entry no provider can resolve. Refuse before rendering.
    if matches!(entry, CredentialSource::Unsupported) {
        return Err(DaemonError::config(
            "cannot write a credential whose source type is not supported",
        ));
    }

    let rendered = toml_edit::ser::to_document(entry)
        .map_err(|e| DaemonError::config(format!("failed to serialize credential: {}", e)))?;

    if let Some(existing) = doc.get_mut(name).and_then(Item::as_table_mut) {
        let kept = existing.remove(TAGS_KEY);
        // A bootstrap that names no boundary keeps the stored one (`scoped-credentials` 2.8).
        let boundary = existing.remove(BOUNDARY_KEY);
        existing.clear();
        for (key, item) in rendered.iter() {
            existing.insert(key, item.clone());
        }
        if let Some(boundary) = boundary {
            existing.insert(BOUNDARY_KEY, boundary);
        }
        match (tags, kept) {
            (Some(tags), _) => set_tags(existing, tags),
            (None, Some(kept)) => {
                existing.insert(TAGS_KEY, kept);
            }
            (None, None) => {}
        }
        return Ok(());
    }

    let mut table = rendered.into_table();
    set_tags(&mut table, tags.unwrap_or(&Tags::new()));
    doc.insert(name, Item::Table(table));
    Ok(())
}

const TAGS_KEY: &str = "tags";
const BOUNDARY_KEY: &str = "boundary_policy";

/// Writes `boundary` as the entry's `boundary_policy`, indented so a person can read and review
/// it; `None` removes the key. Returns `false`, writing nothing, when the entry does not exist.
/// Edits `checked`, the bytes the caller verified, as [`set_tags_from`] does.
pub fn set_boundary_from(
    credentials_path: &std::path::Path,
    checked: &str,
    name: &str,
    boundary: Option<&crate::policy::PolicyDocument>,
    before_write: impl FnMut(&str) -> Result<()>,
) -> Result<Option<String>> {
    edit_credentials_with(
        credentials_path,
        checked,
        |doc| match doc.get_mut(name).and_then(Item::as_table_mut) {
            Some(table) => {
                set_boundary(table, boundary);
                true
            }
            None => false,
        },
        before_write,
        write_config_file,
    )
}

fn set_boundary(table: &mut toml_edit::Table, boundary: Option<&crate::policy::PolicyDocument>) {
    match boundary {
        Some(doc) => {
            table.insert(BOUNDARY_KEY, toml_edit::value(doc.pretty()));
        }
        None => {
            table.remove(BOUNDARY_KEY);
        }
    }
}

/// Writes `tags` as the entry's inline `tags` table; an empty set removes the table, so an
/// untagged entry reads exactly as it did before tags existed.
fn set_tags(table: &mut toml_edit::Table, tags: &Tags) {
    if tags.is_empty() {
        table.remove(TAGS_KEY);
        return;
    }
    let inline: toml_edit::InlineTable = tags
        .iter()
        .map(|(k, v)| (k.as_str(), toml_edit::Value::from(v.as_str())))
        .collect();
    table.insert(TAGS_KEY, Item::Value(toml_edit::Value::InlineTable(inline)));
}

const MAX_NAME_LEN: usize = 64;

/// Validate an env or credential name for use as both a TOML key and a path component.
///
/// Names reach the filesystem as directory names under `credentials/`, so this is the
/// boundary that keeps `--env ../../etc` from escaping the data directory.
pub fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(DaemonError::config("name must not be empty"));
    }
    if name.len() > MAX_NAME_LEN {
        return Err(DaemonError::config(format!(
            "name '{}' is {} characters; the maximum is {}",
            name,
            name.len(),
            MAX_NAME_LEN
        )));
    }
    // Also covers "." and "..", which the character set below would otherwise allow.
    if name.starts_with('.') {
        return Err(DaemonError::config(format!(
            "name '{}' must not start with '.'",
            name
        )));
    }
    // "default" renders as `[profile default]` in credential_process output, which shadows the
    // bare `[default]` section that SDKs read for the default profile — a different identity.
    if name == "default" {
        return Err(DaemonError::config(
            "name 'default' is reserved: it would render as '[profile default]' in AWS credential \
             files, shadowing the '[default]' section. Use a distinct name.",
        ));
    }
    if let Some(bad) = name
        .chars()
        .find(|c| !matches!(c, 'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '_' | '-'))
    {
        return Err(DaemonError::config(format!(
            "name '{}' contains invalid character '{}'; use letters, digits, '.', '_', or '-'",
            name, bad
        )));
    }
    Ok(())
}

#[cfg(test)]
#[allow(
    clippy::panic_in_result_fn,
    reason = "assert_eq! in async test fns returning Result is idiomatic"
)]
mod tests {
    use super::*;

    mod tags {
        use super::super::*;
        use crate::tags::{Tags, MAX_TAGS};
        use proptest::collection::btree_map;
        use proptest::prelude::*;

        const SSO: &str = r#"type = "aws-idc-sso"
start_url = "https://example.awsapps.com/start"
sso_region = "us-east-1"
account_id = "111111111111"
role_name = "Developer"
"#;

        /// `AwsWebIdentityConfig` denies unknown fields, so it is the source a misrouted `tags`
        /// key would break.
        const WEB_IDENTITY: &str = r#"type = "aws-web-identity"
role_arn = "arn:aws:iam::111111111111:role/r"
region = "us-east-1"
"#;

        fn render(body: &str, tags: &Tags) -> String {
            let mut table = toml_edit::InlineTable::new();
            for (k, v) in tags {
                table.insert(k, v.as_str().into());
            }
            format!("[dev]\n{body}tags = {table}\n")
        }

        /// The text parsed, then its tags folded and checked: what a caller serves from.
        fn checked(text: &str) -> Result<CredentialEntries> {
            let mut entries = parse_tagged(text)?;
            check_tags(&mut entries)?;
            Ok(entries)
        }

        proptest! {
            /// Tags survive a parse exactly, and the source beside them parses as if they were
            /// absent, for a lenient source and a strict one alike.
            #[test]
            fn tags_round_trip_beside_any_source(
                tags in btree_map("[a-z0-9][a-z0-9._-]{0,62}", "[ -~]{0,256}", 0..=MAX_TAGS),
                strict in any::<bool>(),
            ) {
                let body = if strict { WEB_IDENTITY } else { SSO };
                let parsed = parse_tagged(&render(body, &tags)).expect("parses");
                let untagged = parse_sources(&format!("[dev]\n{body}")).expect("parses");
                prop_assert_eq!(&parsed["dev"].tags, &tags);
                prop_assert_eq!(parsed["dev"].source.source_type(), untagged["dev"].source_type());
            }

            /// A tag that breaks the grammar still parses, so drift is judged on it like any
            /// edit, and then fails the tag check with a message naming the key.
            #[test]
            fn a_bad_tag_key_parses_then_fails_the_check_naming_it(bad in "[a-z]{0,4}[\\u{e0}-\\u{ff}][a-z]{0,4}|[._-][a-z]{0,8}|[a-z0-9]{64,70}") {
                let text = render(SSO, &Tags::from([(bad.clone(), "v".into())]));
                prop_assert_eq!(&parse_tagged(&text).expect("a bad tag still parses")["dev"].tags[&bad], "v");
                let err = checked(&text).expect_err("accepted a bad tag key").to_string();
                prop_assert!(err.contains(&bad), "error {err:?} does not name {bad:?}");
            }
        }

        proptest! {
            /// Requirement 1.4: a hand-edited file may spell a key in any case; the load returns
            /// it folded, with the value byte for byte.
            #[test]
            fn a_load_folds_any_case_keys(
                tags in btree_map("[a-z0-9][a-z0-9._-]{0,62}", "[ -~]{0,64}", 0..8),
                up in proptest::collection::vec(any::<bool>(), 63),
            ) {
                let spelled: Tags = tags
                    .iter()
                    .map(|(k, v)| {
                        let k = k.chars().zip(up.iter().chain(std::iter::repeat(&false)))
                            .map(|(c, u)| if *u { c.to_ascii_uppercase() } else { c })
                            .collect();
                        (k, v.clone())
                    })
                    .collect();
                let parsed = checked(&render(SSO, &spelled)).expect("parses");
                prop_assert_eq!(&parsed["dev"].tags, &tags);
            }
        }

        /// Requirement 1.6: two spellings of one key in an entry fail the load, naming the
        /// credential and both spellings; neither value is picked or quoted.
        #[test]
        fn two_spellings_of_one_key_fail_the_load_naming_both() {
            let text = render(
                SSO,
                &Tags::from([
                    ("Env".into(), "sk-planted-a".into()),
                    ("env".into(), "sk-planted-b".into()),
                ]),
            );
            let err = checked(&text).expect_err("collision accepted").to_string();
            for want in ["'dev'", "\"Env\"", "\"env\""] {
                assert!(err.contains(want), "{err} lacks {want}");
            }
            assert!(!err.contains("sk-planted"), "{err}");
        }

        #[test]
        fn a_strict_source_accepts_a_tag_table() {
            let text = render(WEB_IDENTITY, &Tags::from([("team".into(), "x".into())]));
            parse_sources(&text).expect("tags must not reach the strict source");
        }

        /// Tags must not become a hole in the strict source's typo check: a stray key beside
        /// them is still refused. The load error gives a position and never quotes the file, so
        /// the refusal is asserted, not its wording.
        #[test]
        fn a_strict_source_still_refuses_a_stray_key_beside_tags() {
            let tagged = render(WEB_IDENTITY, &Tags::from([("team".into(), "x".into())]));
            parse_sources(&tagged).expect("tags alone are accepted");
            assert!(parse_sources(&format!("{tagged}bogus = 1\n")).is_err());
        }

        /// The error names the key and never quotes the value: a value may be something the owner
        /// would not want in a log.
        #[test]
        fn a_bad_tag_value_fails_the_load_without_quoting_it() {
            let text = render(
                SSO,
                &Tags::from([("team".into(), "sk-planted\u{7}".into())]),
            );
            let err = checked(&text)
                .expect_err("control character accepted")
                .to_string();
            assert!(err.contains("team"), "{err}");
            assert!(!err.contains("sk-planted"), "{err}");
        }

        /// Requirement 3.2: a re-bootstrap that names no tags rewrites the source and keeps the
        /// entry's tag set, whatever the source was before.
        #[test]
        fn an_upsert_keeps_the_entry_tags() {
            let tags = Tags::from([("team".into(), "payments".into())]);
            for body in [SSO, WEB_IDENTITY] {
                let mut doc: DocumentMut = render(body, &tags).parse().expect("toml");
                upsert_in_doc(&mut doc, "dev", &super::sso_entry(), None).expect("upsert");
                let kept = doc["dev"]
                    .get("tags")
                    .and_then(Item::as_inline_table)
                    .map(|t| {
                        t.iter()
                            .map(|(k, v)| (k.to_owned(), v.as_str().unwrap_or_default().to_owned()))
                            .collect::<Tags>()
                    });
                assert_eq!(kept.as_ref(), Some(&tags), "{doc}");
            }
        }

        #[test]
        fn thirty_three_tags_fail_the_load() {
            let tags: Tags = (0..=MAX_TAGS)
                .map(|i| (format!("k{i}"), "v".into()))
                .collect();
            assert!(checked(&render(SSO, &tags)).is_err());
        }
    }

    fn sso_entry() -> CredentialSource {
        CredentialSource::AwsIdcSso(SsoConfig {
            start_url: "https://example.awsapps.com/start".into(),
            sso_region: "us-east-1".into(),
            account_id: "111111111111".into(),
            role_name: "Developer".into(),
            identity_type: Default::default(),
            allowed_roles: Vec::new(),
            remote: false,
            callback_port: None,
        })
    }

    #[test]
    fn parses_sso_entry() {
        let toml = r#"
[dev]
type = "aws-idc-sso"
start_url = "https://example.awsapps.com/start"
sso_region = "us-east-1"
account_id = "111111111111"
role_name = "Developer"
"#;
        let credentials: CredentialSources = toml::from_str(toml).unwrap();
        match &credentials["dev"] {
            CredentialSource::AwsIdcSso(sso) => {
                assert_eq!(sso.start_url, "https://example.awsapps.com/start");
                assert_eq!(sso.account_id, "111111111111");
                assert_eq!(sso.role_name, "Developer");
            }
            other => panic!("expected sso, got {:?}", other),
        }
    }

    #[test]
    fn missing_field_names_the_field() {
        let toml = r#"
[dev]
type = "aws-idc-sso"
start_url = "https://example.awsapps.com/start"
sso_region = "us-east-1"
role_name = "Developer"
"#;
        let err = toml::from_str::<CredentialSources>(toml)
            .unwrap_err()
            .to_string();
        assert!(err.contains("account_id"), "unexpected error: {}", err);
    }

    #[test]
    fn unknown_type_parses_as_unsupported() {
        let toml = r#"
[legacy]
type = "some-future-source"
some_field = "value"
"#;
        let credentials: CredentialSources = toml::from_str(toml).unwrap();
        assert!(matches!(
            credentials["legacy"],
            CredentialSource::Unsupported
        ));
    }

    #[test]
    fn unknown_type_does_not_break_sibling_entries() {
        let toml = r#"
[future]
type = "iam"

[dev]
type = "aws-idc-sso"
start_url = "https://example.awsapps.com/start"
sso_region = "us-east-1"
account_id = "111111111111"
role_name = "Developer"
"#;
        let credentials: CredentialSources = toml::from_str(toml).unwrap();
        assert!(matches!(credentials["dev"], CredentialSource::AwsIdcSso(_)));
        assert!(matches!(
            credentials["future"],
            CredentialSource::Unsupported
        ));
    }

    #[test]
    fn upsert_writes_a_new_table() {
        let mut doc = DocumentMut::new();
        upsert_in_doc(&mut doc, "dev", &sso_entry(), None).unwrap();
        let out = doc.to_string();
        assert!(out.contains("[dev]"));
        assert!(out.contains(r#"type = "aws-idc-sso""#));
        assert!(out.contains(r#"account_id = "111111111111""#));
    }

    #[test]
    fn upsert_preserves_comments_and_unrelated_entries() {
        let original = r#"# my credential sources
[dev]
type = "aws-idc-sso"
start_url = "https://old.awsapps.com/start"
sso_region = "us-west-2"
account_id = "999999999999"
role_name = "Old"

# keep me
[other]
type = "aws-idc-sso"
start_url = "https://other.awsapps.com/start"
sso_region = "eu-west-1"
account_id = "222222222222"
role_name = "Reader"
"#;
        let mut doc = original.parse::<DocumentMut>().unwrap();
        upsert_in_doc(&mut doc, "dev", &sso_entry(), None).unwrap();
        let out = doc.to_string();

        assert!(out.contains("# my credential sources"));
        assert!(out.contains("# keep me"));
        assert!(out.contains(r#"account_id = "111111111111""#));
        assert!(!out.contains("999999999999"));
        assert!(out.contains(r#"account_id = "222222222222""#));
    }

    #[test]
    fn upsert_drops_stale_keys_from_a_prior_source_type() {
        // A [dev] entry left over from an iam-user source, carrying secret material the
        // new aws-idc-sso source does not own. Re-bootstrapping must not leave it behind.
        let original = r#"[dev]
type = "aws-iam-user"
access_key_id = "AKIAOLD"
secret_access_key = "leftover-secret"
"#;
        let mut doc = original.parse::<DocumentMut>().unwrap();
        upsert_in_doc(&mut doc, "dev", &sso_entry(), None).unwrap();
        let out = doc.to_string();

        assert!(out.contains(r#"type = "aws-idc-sso""#));
        assert!(
            !out.contains("secret_access_key"),
            "stale secret key must not linger: {out}"
        );
        assert!(!out.contains("leftover-secret"));
        assert!(!out.contains("AKIAOLD"));
    }

    #[test]
    fn upsert_same_type_updates_fields_and_reverts_omitted_to_default() {
        // Same-type re-bootstrap: a set field is overwritten, and a field the new entry
        // leaves at its default (identity_type Human, which serializes to no key) must
        // revert rather than keep the stale "agent" label.
        let original = r#"[dev]
type = "aws-idc-sso"
start_url = "https://example.awsapps.com/start"
sso_region = "us-east-1"
account_id = "999999999999"
role_name = "Developer"
identity_type = "agent"
"#;
        let mut doc = original.parse::<DocumentMut>().unwrap();
        // sso_entry() has account_id 111.. and identity_type at its Human default.
        upsert_in_doc(&mut doc, "dev", &sso_entry(), None).unwrap();
        let out = doc.to_string();

        assert!(out.contains(r#"account_id = "111111111111""#));
        assert!(!out.contains("999999999999"));
        assert!(
            !out.contains("identity_type"),
            "omitted default field must not linger: {out}"
        );

        let credentials: CredentialSources = toml::from_str(&out).unwrap();
        match &credentials["dev"] {
            CredentialSource::AwsIdcSso(sso) => {
                assert_eq!(sso.account_id, "111111111111");
                assert_eq!(sso.identity_type, crate::config::IdentityType::default());
            }
            other => panic!("expected sso, got {other:?}"),
        }
    }

    /// `upsert_in_doc` renders through serde rather than a hand-kept field list, so this is
    /// what catches a field that stops being written — a `skip_serializing_if` added to
    /// `SsoConfig`, say. Compare every field, not just the variant.
    #[test]
    fn upsert_round_trips_every_field() {
        let mut doc = DocumentMut::new();
        upsert_in_doc(&mut doc, "dev", &sso_entry(), None).unwrap();
        let credentials: CredentialSources = toml::from_str(&doc.to_string()).unwrap();
        match (&credentials["dev"], &sso_entry()) {
            (CredentialSource::AwsIdcSso(got), CredentialSource::AwsIdcSso(want)) => {
                assert_eq!(got.start_url, want.start_url);
                assert_eq!(got.sso_region, want.sso_region);
                assert_eq!(got.account_id, want.account_id);
                assert_eq!(got.role_name, want.role_name);
            }
            (other, _) => panic!("expected sso, got {:?}", other),
        }
    }

    #[test]
    fn unsupported_entry_cannot_be_written() {
        let mut doc = DocumentMut::new();
        assert!(upsert_in_doc(&mut doc, "x", &CredentialSource::Unsupported, None).is_err());
    }

    #[test]
    fn remove_from_doc_leaves_others() {
        let mut doc = r#"
[dev]
type = "aws-idc-sso"
start_url = "a"
sso_region = "b"
account_id = "c"
role_name = "d"

[keep]
type = "aws-idc-sso"
start_url = "a"
sso_region = "b"
account_id = "c"
role_name = "d"
"#
        .parse::<DocumentMut>()
        .unwrap();
        doc.remove("dev");
        let out = doc.to_string();
        assert!(!out.contains("[dev]"));
        assert!(out.contains("[keep]"));
    }

    #[test]
    fn a_hand_edit_on_disk_refuses_the_removal_and_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("credentials.toml");
        let checked = "[dev]\ntype = \"sso\"\n[keep]\ntype = \"sso\"\n";
        let edited = format!("{checked}[hand]\ntype = \"sso\"\n");
        std::fs::write(&path, &edited).unwrap();
        let mut sealed = Vec::new();

        let refused = remove_credential_from(&path, checked, "dev", |text| {
            sealed.push(text.to_owned());
            Ok(())
        });

        assert!(refused.is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
        let [attempted, rolled_back] = sealed.as_slice() else {
            panic!("expected a seal for the new text and a rollback, got {sealed:?}");
        };
        assert!(!attempted.contains("[dev]"));
        assert_eq!(rolled_back, checked);
    }

    #[test]
    fn a_failed_write_reseals_the_checked_text() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("credentials.toml");
        let checked = "[dev]\ntype = \"sso\"\n[keep]\ntype = \"sso\"\n";
        std::fs::write(&path, checked).unwrap();
        let mut sealed = Vec::new();

        let refused = remove_credential_with(
            &path,
            checked,
            "dev",
            |text| {
                sealed.push(text.to_owned());
                Ok(())
            },
            |_, _| Err(DaemonError::config("write failed")),
        );

        assert!(refused.is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), checked);
        let [_attempted, rolled_back] = sealed.as_slice() else {
            panic!("expected a seal for the new text and a rollback, got {sealed:?}");
        };
        assert_eq!(rolled_back, checked);
    }

    #[test]
    fn a_failed_before_write_leaves_the_file_as_checked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("credentials.toml");
        let checked = "[dev]\ntype = \"sso\"\n[keep]\ntype = \"sso\"\n";
        std::fs::write(&path, checked).unwrap();

        let refused = remove_credential_from(&path, checked, "dev", |_| {
            Err(DaemonError::config("seal failed"))
        });

        assert!(refused.is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), checked);
    }

    #[test]
    fn a_failed_write_after_the_seal_reseals_the_checked_text() {
        let dir = tempfile::tempdir().unwrap();
        // A directory where the file should be fails the re-read, which runs after the seal.
        let path = dir.path().join("credentials.toml");
        std::fs::create_dir(&path).unwrap();
        let checked = "[dev]\ntype = \"sso\"\n[keep]\ntype = \"sso\"\n";
        let mut sealed = Vec::new();

        let refused = remove_credential_from(&path, checked, "dev", |text| {
            sealed.push(text.to_owned());
            Ok(())
        });

        assert!(refused.is_err());
        let [attempted, rolled_back] = sealed.as_slice() else {
            panic!("expected a seal for the new text and a rollback, got {sealed:?}");
        };
        assert!(!attempted.contains("[dev]"));
        assert_eq!(rolled_back, checked);
    }

    #[test]
    fn validate_name_accepts_ordinary_names() {
        for name in ["dev", "dev-1", "dev_1", "dev.1", "A0", "x"] {
            assert!(validate_name(name).is_ok(), "rejected '{}'", name);
        }
    }

    #[test]
    fn validate_name_rejects_path_traversal() {
        for name in ["..", ".", "../etc", "a/b", "a\\b", "./x"] {
            assert!(validate_name(name).is_err(), "accepted '{}'", name);
        }
    }

    #[test]
    fn validate_name_rejects_empty_and_overlong() {
        assert!(validate_name("").is_err());
        assert!(validate_name(&"a".repeat(MAX_NAME_LEN)).is_ok());
        assert!(validate_name(&"a".repeat(MAX_NAME_LEN + 1)).is_err());
    }

    #[test]
    fn validate_name_rejects_shell_and_whitespace_characters() {
        for name in ["a b", "a;b", "a$b", "a\nb", "a\0b", "café"] {
            assert!(validate_name(name).is_err(), "accepted '{}'", name);
        }
    }

    #[test]
    fn validate_name_error_names_the_offending_character() {
        let err = validate_name("a/b").unwrap_err().to_string();
        assert!(err.contains('/'), "unexpected error: {}", err);
    }

    #[test]
    fn credential_data_dir_is_under_credentials() {
        let dir = credential_data_dir("dev");
        assert!(dir.ends_with("credentials/dev"));
    }

    #[test]
    fn parses_iam_user_entry() {
        // The secret is no longer in credentials.toml (it lives in iam_user.enc), so an entry is
        // just the non-secret knobs.
        let toml = "[work]\ntype = \"aws-iam-user\"\nregion = \"us-east-1\"\nduration_seconds = 43200\n\n[auto]\ntype = \"aws-iam-user\"\nregion = \"us-west-2\"\n";
        let credentials: CredentialSources = toml::from_str(toml).unwrap();
        match &credentials["work"] {
            CredentialSource::AwsIamUser(c) => {
                assert_eq!(c.region, "us-east-1");
                assert_eq!(c.duration_seconds, Some(43200));
            }
            other => panic!("expected aws-iam-user, got {:?}", other),
        }
        match &credentials["auto"] {
            CredentialSource::AwsIamUser(c) => {
                assert!(c.duration_seconds.is_none());
                assert!(c.mfa_serial.is_none());
            }
            other => panic!("expected aws-iam-user, got {:?}", other),
        }
    }

    #[test]
    fn parses_iam_user_mfa_serial() {
        let toml = "[work]\ntype = \"aws-iam-user\"\nregion = \"us-east-1\"\nmfa_serial = \"arn:aws:iam::111111111111:mfa/user\"\n";
        let credentials: CredentialSources = toml::from_str(toml).unwrap();
        match &credentials["work"] {
            CredentialSource::AwsIamUser(c) => {
                assert_eq!(
                    c.mfa_serial.as_deref(),
                    Some("arn:aws:iam::111111111111:mfa/user")
                )
            }
            other => panic!("expected aws-iam-user, got {:?}", other),
        }
    }

    #[test]
    fn iam_user_missing_region_names_the_field() {
        let toml = "[work]\ntype = \"aws-iam-user\"\n";
        let err = toml::from_str::<CredentialSources>(toml)
            .unwrap_err()
            .to_string();
        assert!(err.contains("region"), "unexpected error: {}", err);
    }

    /// `creds login` has to reach the same browser the first login did, and the stored config is
    /// the only record of which one that was — so `remote` must survive the round trip, and an
    /// entry written before the field existed must still read as same-device.
    #[test]
    fn aws_login_remote_round_trips_and_defaults_to_same_device(
    ) -> std::result::Result<(), Box<dyn std::error::Error>> {
        use crate::config::AwsLoginConfig;

        let remote = AwsLoginConfig {
            region: "us-east-1".into(),
            callback_port: None,
            remote: true,
            identity_type: Default::default(),
        };
        let serialized = toml::to_string(&remote)
            .map_err(|e| crate::error::DaemonError::config(e.to_string()))?;
        assert!(toml::from_str::<AwsLoginConfig>(&serialized)?.remote);

        assert!(!toml::from_str::<AwsLoginConfig>("region = \"us-east-1\"\n")?.remote);
        Ok(())
    }

    #[test]
    fn oauth_client_credentials_round_trip() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        use crate::config::OauthGrant;

        let original = OauthConfig {
            token_url: "https://auth.example.com/token".into(),
            client_id: "my-service-client".into(),
            scope: Some("read write".into()),
            grant: OauthGrant::ClientCredentials,
            identity_type: Default::default(),
        };

        let serialized = toml::to_string(&original)
            .map_err(|e| crate::error::DaemonError::config(e.to_string()))?;
        // client_secret must not appear in the serialized output
        assert!(
            !serialized.contains("client_secret"),
            "client_secret leaked into credentials.toml: {serialized}"
        );
        let restored: OauthConfig = toml::from_str(&serialized)?;

        assert_eq!(restored.token_url, original.token_url);
        assert_eq!(restored.client_id, original.client_id);
        assert_eq!(restored.scope, original.scope);
        assert!(
            matches!(restored.grant, OauthGrant::ClientCredentials),
            "grant variant changed after round-trip"
        );
        Ok(())
    }

    #[test]
    fn oauth_toml_with_legacy_client_secret_field_is_ignored(
    ) -> std::result::Result<(), Box<dyn std::error::Error>> {
        // A hand-authored entry with client_secret must parse without error — the field is
        // silently ignored so existing files do not break on upgrade.
        use crate::config::OauthGrant;
        let toml_input = concat!(
            "token_url = \"https://auth.example.com/token\"\n",
            "client_id = \"my-client\"\n",
            "client_secret = \"old-secret\"\n",
            "grant = \"client-credentials\"\n",
        );
        let config: OauthConfig = toml::from_str(toml_input)?;
        assert_eq!(config.client_id, "my-client");
        assert!(matches!(config.grant, OauthGrant::ClientCredentials));
        Ok(())
    }

    /// `#[serde(other)]` on `OauthGrant::Unsupported` is the mechanism that prevents a
    /// forward-looking grant type from making the whole credentials file unparseable. Verifying it
    /// here catches any accidental removal of that attribute.
    #[test]
    fn unknown_grant_degrades_gracefully() -> std::result::Result<(), Box<dyn std::error::Error>> {
        use crate::config::OauthGrant;

        let toml_input = concat!(
            "token_url = \"https://auth.example.com/token\"\n",
            "client_id = \"my-client\"\n",
            "client_secret = \"s3cr3t\"\n",
            "grant = \"some-future-grant\"\n",
        );

        let config: OauthConfig = toml::from_str(toml_input)?;
        assert!(
            matches!(config.grant, OauthGrant::Unsupported),
            "unknown grant should degrade to Unsupported, got {:?}",
            config.grant
        );
        Ok(())
    }

    #[test]
    fn client_secret_debug_redacts_value() {
        use crate::config::ClientSecret;
        const SECRET: &str = "xK9mP2nQ8rL5wA3j-very-secret";
        let s = ClientSecret(SECRET.into());
        let debug_output = format!("{s:?}");
        assert!(
            !debug_output.contains(SECRET),
            "secret leaked into Debug output: {debug_output}"
        );
        assert!(
            debug_output.contains("[redacted]"),
            "redaction marker absent from Debug output: {debug_output}"
        );
    }

    /// `scoped-credentials` Requirements 2.1, 2.2, 2.8, and `drift-detection` 1.10.
    mod boundary {
        use super::*;
        use crate::policy::PolicyDocument;

        const ENTRY: &str = r#"[agent-ro]
type = "aws-idc-sso"
start_url = "https://example.awsapps.com/start"
sso_region = "us-west-2"
account_id = "123456789012"
role_name = "Developer"
boundary_policy = '''
{
  "Version": "2012-10-17",
  "Statement": [{ "Effect": "Allow", "Action": "s3:GetObject", "Resource": "*" }]
}
'''
"#;

        fn canonical(text: &str) -> Vec<u8> {
            let entries = parse_tagged(text).expect("parses");
            crate::config::snapshot::canonical_credentials(
                501,
                std::path::Path::new("callers/501/credentials.toml"),
                &entries,
            )
            .expect("canonical")
        }

        #[test]
        fn a_boundary_is_read_beside_the_source_and_judged_by_its_content() {
            let entries = parse_tagged(ENTRY).expect("parses");
            let doc = entries["agent-ro"]
                .boundary()
                .expect("present")
                .expect("valid");
            assert_eq!(
                doc.normal_form(),
                r#"{"Statement":[{"Action":"s3:GetObject","Effect":"Allow","Resource":"*"}],"Version":"2012-10-17"}"#
            );
        }

        #[test]
        fn a_boundary_on_a_source_that_cannot_be_scoped_invalidates_that_entry() {
            let text = r#"[gh]
type = "jwt"
boundary_policy = '{"Statement":[]}'
"#;
            let entries = parse_tagged(text).expect("still parses; the entry is what is invalid");
            let err = entries["gh"]
                .boundary()
                .expect("present")
                .expect_err("refused");
            assert!(err.contains("jwt"), "{err}");
        }

        #[test]
        fn a_boundary_that_is_not_a_policy_invalidates_that_entry_and_is_not_drift() {
            let bad = ENTRY.replace(
                "\"Effect\": \"Allow\"",
                "\"Effect\": \"Allow\", \"Effect\": \"Deny\"",
            );
            let entries = parse_tagged(&bad).expect("parses");
            let err = entries["agent-ro"]
                .boundary()
                .expect("present")
                .expect_err("refused");
            assert!(err.contains("repeats the key"), "{err}");
            let none = ENTRY
                .split("boundary_policy")
                .next()
                .expect("prefix")
                .to_owned();
            assert_eq!(
                canonical(&bad),
                canonical(&none),
                "no normal form, nothing to compare"
            );
        }

        #[test]
        fn whitespace_never_decides_drift_and_content_and_presence_always_do() {
            let compact = ENTRY.replace(
                "{\n  \"Version\": \"2012-10-17\",\n  \"Statement\": [{ \"Effect\": \"Allow\", \"Action\": \"s3:GetObject\", \"Resource\": \"*\" }]\n}",
                r#"{"Statement":[{"Resource":"*","Action":"s3:GetObject","Effect":"Allow"}],"Version":"2012-10-17"}"#,
            );
            assert_ne!(compact, ENTRY, "the replacement applied");
            assert_eq!(canonical(&compact), canonical(ENTRY));
            let changed = ENTRY.replace("s3:GetObject", "s3:PutObject");
            assert_ne!(canonical(&changed), canonical(ENTRY));
            let absent = ENTRY
                .split("boundary_policy")
                .next()
                .expect("prefix")
                .to_owned();
            assert_ne!(canonical(&absent), canonical(ENTRY));
        }

        #[test]
        fn a_re_bootstrap_that_names_no_boundary_keeps_the_stored_one() {
            let mut doc: DocumentMut = ENTRY.parse().expect("toml");
            upsert_in_doc(&mut doc, "agent-ro", &sso_entry(), None).expect("upsert");
            let entries = parse_tagged(&doc.to_string()).expect("parses");
            assert!(entries["agent-ro"].boundary().expect("kept").is_ok());
        }

        #[test]
        fn a_boundary_is_written_readably_and_removed_entirely() {
            let dir = tempfile::tempdir().expect("tmp");
            let path = dir.path().join("credentials.toml");
            let start = ENTRY
                .split("boundary_policy")
                .next()
                .expect("prefix")
                .to_owned();
            std::fs::write(&path, &start).expect("write");
            let doc = PolicyDocument::parse(
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"*"}]}"#,
            )
            .expect("valid");
            let written = set_boundary_from(&path, &start, "agent-ro", Some(&doc), |_| Ok(()))
                .expect("written")
                .expect("entry exists");
            assert!(
                written.contains("\"Action\": \"s3:ListBucket\""),
                "indented:\n{written}"
            );
            let read = parse_tagged(&written).expect("parses");
            assert_eq!(
                read["agent-ro"]
                    .boundary()
                    .expect("present")
                    .expect("valid"),
                doc
            );

            let removed = set_boundary_from(&path, &written, "agent-ro", None, |_| Ok(()))
                .expect("written")
                .expect("entry exists");
            assert!(!removed.contains("boundary_policy"), "{removed}");
            assert!(
                set_boundary_from(&path, &removed, "missing", None, |_| Ok(()))
                    .expect("no error")
                    .is_none()
            );
        }

        #[test]
        fn every_scopable_source_names_its_region() {
            let ra: CredentialSource = toml::from_str(
                r#"type = "aws-roles-anywhere"
trust_anchor_arn = "arn:aws:rolesanywhere:eu-west-1:111111111111:trust-anchor/ta"
profile_arn = "arn:aws:rolesanywhere:eu-west-1:111111111111:profile/p"
role_arn = "arn:aws:iam::111111111111:role/r"
"#,
            )
            .expect("parses");
            assert_eq!(ra.scope_region().as_deref(), Some("eu-west-1"));
            assert_eq!(sso_entry().scope_region().as_deref(), Some("us-east-1"));
        }
    }
}
