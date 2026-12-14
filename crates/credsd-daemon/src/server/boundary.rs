//! `boundary/set`, `boundary/unset`, and `boundary/get` (`scoped-credentials` Requirement 3).
//!
//! A first boundary is ungated, because it can only narrow. Replacing a boundary and removing
//! one are gated, because the daemon cannot tell a replacement from a widening. Whether a set is
//! first is decided under the write lock that performs it, against the bytes the drift check
//! verified (Requirement 3.7), so a first set that loses a race to another is a replace.

use serde_json::Value;

use crate::credential_store::Lookup;
use crate::server::bootstrap::TomlFiles;
use crate::server::dispatch::{
    apply_boundary, config_invalid, credential_access, credential_not_found, internal,
    layer_refusal, serve_refusal, to_value, Daemon, Stage,
};
use crate::server::integrity::precheck_for_write;
use crate::server::presence::Op;
use crate::server::revalidate::CREDENTIALS;
use crate::server::routes::PeerInfo;
use credsd_core::config::credentials::{CredentialSource, TaggedSource};
use credsd_core::policy::PolicyDocument;
use credsd_core::providers::scope::{self, Failure, Layer};
use credsd_core::rpc::{
    BoundaryGetResult, BoundaryParams, BoundarySetParams, BoundarySetResult, BoundaryUnsetResult,
    DomainCode, Request, RpcError, ScopeDetail, METHOD_BOUNDARY_SET,
};

/// The second layer of a trial. It allows everything, so it narrows nothing; it asks only whether
/// the boundary allows `sts:GetScopedCredentials` (design Decision 5).
const PASS_THROUGH: &str =
    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#;

/// What a trial found. `verified` is false when there was no base session to try the policy on.
pub(crate) struct Trial {
    pub(crate) verified: bool,
    pub(crate) allows_further_scoping: Option<bool>,
}

pub(crate) async fn set(
    request: &Request,
    peer: &PeerInfo,
    daemon: &Daemon,
) -> Result<Value, RpcError> {
    let uid = credential_access(peer)?;
    let params: BoundarySetParams = request.params_as()?;
    let credential = params.credential;
    let policy = PolicyDocument::parse(&params.policy.0).map_err(|refusal| {
        RpcError::scope(
            DomainCode::ValidationError,
            format!("policy for '{credential}' {refusal}. Nothing was stored."),
            ScopeDetail {
                reason: Some(refusal.reason()),
                layer: Some(Layer::Boundary.as_str()),
                digest: None,
            },
            refusal.remediation(),
        )
    })?;
    // Over drift nothing is tried or written: the trial would act on a source a hand edit chose.
    let files = TomlFiles::read(uid).map_err(|e| internal(e.to_string()))?;
    precheck_for_write(daemon, uid, &files, &[CREDENTIALS])?;
    let caller = daemon.caller_state(uid);
    let source = caller
        .credentials
        .get(&credential)
        .ok_or_else(credential_not_found)?;
    let Some(region) = source.scope_region() else {
        return Err(cannot_carry(&credential, source));
    };
    if let Some(Ok(current)) = caller.boundaries.get(&credential) {
        if current == &policy {
            return unchanged(&credential, &policy);
        }
    }

    // The trial runs before the lock, so a slow STS call does not spend the lock's hold budget.
    let trial = trial(daemon, uid, &credential, &policy, &region).await?;

    let guard = daemon.write_guard(uid).await;
    let files = TomlFiles::read(uid).map_err(|e| internal(e.to_string()))?;
    precheck_for_write(daemon, uid, &files, &[CREDENTIALS])?;
    match stored_boundary(&files, &credential)? {
        None => {
            apply_boundary(
                &guard.held(),
                uid,
                &credential,
                Some(&policy),
                &files,
                daemon,
            )?;
            audit(
                peer,
                uid,
                METHOD_BOUNDARY_SET,
                &credential,
                None,
                Some(&policy),
            );
            to_value(BoundarySetResult {
                credential,
                digest: policy.digest(),
                changed: true,
                verified: trial.verified,
                allows_further_scoping: trial.allows_further_scoping,
            })
        }
        Some(Ok(current)) if current == policy => unchanged(&credential, &policy),
        Some(current) => {
            let current_digest = match &current {
                Ok(doc) => doc.digest(),
                Err(_) => "(not a valid policy)".to_owned(),
            };
            let description = format!(
                "replace the boundary of credential '{credential}'\n  current  {current_digest}\n  \
                 new      {}\n{}\n{}",
                policy.digest(),
                indent(&policy.pretty()),
                indent(&trial_report(&credential, &trial))
            );
            let challenge = daemon.presence.raise(
                peer,
                uid,
                Op::BoundarySet {
                    credential: credential.clone(),
                    policy: policy.normal_form().to_owned(),
                    base: crate::server::bootstrap::records_base_of(uid, &files, &[])
                        .map_err(|e| internal(e.to_string()))?,
                },
                description,
            );
            drop(guard);
            let remediation = format!("sudo creds request approve {}", challenge.id);
            Err(RpcError::approval_required(&challenge, remediation))
        }
    }
}

pub(crate) async fn unset(
    request: &Request,
    peer: &PeerInfo,
    daemon: &Daemon,
) -> Result<Value, RpcError> {
    let uid = credential_access(peer)?;
    let params: BoundaryParams = request.params_as()?;
    let credential = params.credential;
    let guard = daemon.write_guard(uid).await;
    let files = TomlFiles::read(uid).map_err(|e| internal(e.to_string()))?;
    precheck_for_write(daemon, uid, &files, &[CREDENTIALS])?;
    let caller = daemon.caller_state(uid);
    let source = caller
        .credentials
        .get(&credential)
        .ok_or_else(credential_not_found)?;
    let Some(current) = stored_boundary(&files, &credential)? else {
        return to_value(BoundaryUnsetResult {
            credential,
            removed: false,
        });
    };
    let shown = match &current {
        Ok(doc) => format!("  current  {}\n{}", doc.digest(), indent(&doc.pretty())),
        Err(reason) => format!("  current  (not a valid policy: {reason})"),
    };
    let description = format!(
        "remove the boundary of credential '{credential}'\n{shown}\nAfter removal, sessions \
         served for '{credential}' carry every permission of {}.",
        principal_phrase(source)
    );
    let challenge = daemon.presence.raise(
        peer,
        uid,
        Op::BoundaryUnset {
            credential,
            base: crate::server::bootstrap::records_base_of(uid, &files, &[])
                .map_err(|e| internal(e.to_string()))?,
        },
        description,
    );
    drop(guard);
    let remediation = format!("sudo creds request approve {}", challenge.id);
    Err(RpcError::approval_required(&challenge, remediation))
}

pub(crate) fn get(request: &Request, peer: &PeerInfo, daemon: &Daemon) -> Result<Value, RpcError> {
    let uid = credential_access(peer)?;
    let params: BoundaryParams = request.params_as()?;
    let caller = daemon.caller_state(uid);
    if let Some(refusal) = serve_refusal(daemon, uid, &caller, None, Some(&params.credential)) {
        return Err(refusal);
    }
    if !caller.credentials.contains_key(&params.credential) {
        return Err(credential_not_found());
    }
    let (policy, digest) = match caller.boundaries.get(&params.credential) {
        Some(Ok(doc)) => (Some(doc.pretty()), Some(doc.digest())),
        Some(Err(reason)) => {
            return Err(config_invalid(&format!(
                "credential '{}': {reason}",
                params.credential
            )))
        }
        None => (None, None),
    };
    to_value(BoundaryGetResult {
        credential: params.credential,
        policy,
        digest,
    })
}

/// Apply `policy` to the credential's base session, then a pass-through layer on top, and
/// discard both (Requirements 3.5, 3.6). A refusal of the policy fails the method; a refusal of
/// the pass-through layer with `access_denied` is the boundary's answer; any other failure there
/// leaves the question open.
async fn trial(
    daemon: &Daemon,
    uid: u32,
    credential: &str,
    policy: &PolicyDocument,
    region: &str,
) -> Result<Trial, RpcError> {
    let caller = daemon.caller_state(uid);
    let base = match caller.store.get_credential(uid, credential).await {
        Lookup::Ready(base) => Some(base),
        _ => None,
    };
    trial_on(
        base.as_ref(),
        credential,
        policy,
        region,
        caller.store.sts_endpoint(),
    )
    .await
}

/// [`trial`] on a given base session, or none: a bootstrap tries a boundary on the session it
/// has just signed in, before anything is stored (Requirement 3.8).
pub(crate) async fn trial_on(
    base: Option<&credsd_core::credentials::Credentials>,
    credential: &str,
    policy: &PolicyDocument,
    region: &str,
    endpoint: Option<&str>,
) -> Result<Trial, RpcError> {
    let Some(base) = base else {
        return Ok(Trial {
            verified: false,
            allows_further_scoping: None,
        });
    };
    let target = scope::Target { region, endpoint };
    let description = scope::description(Layer::Boundary, credential, policy);
    let bounded = scope::apply(base, &target, policy, &description, 1)
        .await
        .map_err(|error| {
            layer_refusal(
                credential,
                region,
                Layer::Boundary,
                &error,
                Some(policy),
                None,
                false,
                Stage::Trial,
            )
        })?;
    let pass = PolicyDocument::parse(PASS_THROUGH).map_err(|r| internal(r.to_string()))?;
    let pass_description = scope::description(Layer::Scope, credential, &pass);
    let allows_further_scoping =
        match scope::apply(&bounded, &target, &pass, &pass_description, 2).await {
            Ok(_) => Some(true),
            Err(e) => further_scoping_verdict(&e),
        };
    Ok(Trial {
        verified: true,
        allows_further_scoping,
    })
}

/// What a refused pass-through layer says about the boundary. Only STS's own access denial is the
/// boundary's answer; any other failure, an unrecognized STS code included, leaves the question
/// open rather than reporting it as the policy's verdict (Requirement 3.6).
fn further_scoping_verdict(error: &scope::LayerError) -> Option<bool> {
    let denied_by_sts = matches!(error.failure, Failure::AccessDenied { .. })
        && matches!(
            error.sts_code.as_deref(),
            Some("AccessDenied" | "AccessDeniedException")
        );
    if denied_by_sts {
        Some(false)
    } else {
        None
    }
}

/// The trial's findings as the lines a set reports, so a replace's approver reads them too
/// (Requirement 3.6).
pub(crate) fn trial_report(credential: &str, trial: &Trial) -> String {
    let mut lines = vec![if trial.verified {
        "verified with AWS: sts:GetScopedCredentials accepted the policy".to_owned()
    } else {
        format!(
            "not verified with AWS: '{credential}' has no session to verify with; the policy is \
             checked on the next fetch"
        )
    }];
    match (trial.verified, trial.allows_further_scoping) {
        (_, Some(false)) => lines.push(
            "! this boundary does not allow sts:GetScopedCredentials, so a requested scope on \
             this credential will be refused, and so will any narrowing a consumer adds"
                .to_owned(),
        ),
        (true, None) => lines.push(
            "whether it allows further narrowing was not verified; AWS did not answer the check"
                .to_owned(),
        ),
        _ => {}
    }
    lines.join("\n")
}

/// The credential's boundary as the verified bytes hold it.
pub(crate) fn stored_boundary(
    files: &TomlFiles,
    credential: &str,
) -> Result<Option<Result<PolicyDocument, String>>, RpcError> {
    let text = std::str::from_utf8(&files.credentials).map_err(|e| internal(e.to_string()))?;
    let entries =
        credsd_core::config::credentials::parse_tagged(text).map_err(|e| internal(e.detail()))?;
    entries
        .get(credential)
        .map(TaggedSource::boundary)
        .ok_or_else(credential_not_found)
}

/// The stored boundary's digest, or what stands in for one, for the gate's audit record of an
/// approved replace or removal (Requirement 9.3).
pub(crate) fn stored_digest(files: &TomlFiles, credential: &str) -> String {
    match stored_boundary(files, credential) {
        Ok(Some(Ok(doc))) => doc.digest(),
        Ok(Some(Err(_))) => "invalid".to_owned(),
        Ok(None) | Err(_) => "none".to_owned(),
    }
}

fn unchanged(credential: &str, policy: &PolicyDocument) -> Result<Value, RpcError> {
    to_value(BoundarySetResult {
        credential: credential.to_owned(),
        digest: policy.digest(),
        changed: false,
        verified: false,
        allows_further_scoping: None,
    })
}

fn cannot_carry(credential: &str, source: &CredentialSource) -> RpcError {
    RpcError::scope(
        DomainCode::ScopeUnsupportedSource,
        format!(
            "'{credential}' is a {} credential; only AWS session credentials can carry a boundary",
            source.type_name()
        ),
        ScopeDetail::default(),
        "set a boundary only on an AWS session credential",
    )
}

/// Who a credential's sessions act as, in the words a removal challenge uses (Requirement 3.3).
fn principal_phrase(source: &CredentialSource) -> String {
    match source {
        CredentialSource::AwsIdcSso(c) => format!("role {} in {}", c.role_name, c.account_id),
        CredentialSource::AwsRolesAnywhere(c) => format!("role {}", c.role_arn),
        CredentialSource::AwsWebIdentity(c) => format!("role {}", c.role_arn),
        CredentialSource::AwsIamUser(_) => "the IAM user behind it".to_owned(),
        _ => "the principal it signs in as".to_owned(),
    }
}

fn indent(text: &str) -> String {
    text.lines()
        .map(|line| format!("  {line}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The gate's audit record covers gated writes; an ungated first set is recorded here, with the
/// old and new digests (Requirement 9.3).
pub(crate) fn audit(
    peer: &PeerInfo,
    uid: u32,
    operation: &str,
    credential: &str,
    old: Option<&PolicyDocument>,
    new: Option<&PolicyDocument>,
) {
    tracing::info!(
        event = "boundary.changed",
        operation,
        credential,
        owner_uid = uid,
        peer_uid = peer.uid,
        old = %old.map_or_else(|| "none".to_owned(), PolicyDocument::digest),
        new = %new.map_or_else(|| "none".to_owned(), PolicyDocument::digest),
        "boundary changed"
    );
    crate::server::bootstrap::record_mutation(peer, uid, operation, credential);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credential_store::CredentialStore;
    use credsd_core::config::credentials::CredentialSources;
    use credsd_core::config::{DaemonConfig, SsoConfig};
    use credsd_core::credentials::Credentials;
    use std::sync::Arc;

    const UID: u32 = 501;

    fn policy() -> PolicyDocument {
        PolicyDocument::parse(
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#,
        )
        .expect("valid")
    }

    fn scoped_xml(count: i32) -> String {
        format!(
            r#"<GetScopedCredentialsResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetScopedCredentialsResult><Credentials><AccessKeyId>ASIAT</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials><SessionInfo><ScopedSessionId>A:a</ScopedSessionId><Arn>arn:aws:sts::1:assumed-role/D/a</Arn></SessionInfo><ScopedPoliciesCount>{count}</ScopedPoliciesCount></GetScopedCredentialsResult></GetScopedCredentialsResponse>"#
        )
    }

    const DENIED: &str = r#"<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>User: arn:aws:sts::1:assumed-role/D/a is not authorized to perform: sts:GetScopedCredentials</Message></Error></ErrorResponse>"#;

    fn daemon(sts: &str, base: bool) -> Daemon {
        let key = credsd_core::encryption::generate_key().expect("key");
        let encryption =
            Arc::new(credsd_core::encryption::EncryptionService::new(key).expect("enc"));
        let mut sources = CredentialSources::default();
        sources.insert(
            "agent".into(),
            CredentialSource::AwsIdcSso(SsoConfig {
                start_url: "https://example.awsapps.com/start".into(),
                sso_region: "us-west-2".into(),
                account_id: "111111111111".into(),
                role_name: "Developer".into(),
                identity_type: Default::default(),
                allowed_roles: Vec::new(),
                remote: false,
                callback_port: None,
            }),
        );
        let store = CredentialStore::new(
            UID,
            &sources,
            encryption.clone(),
            Arc::new(tokio::sync::Mutex::new(())),
            crate::credential_store::records_verified(),
        )
        .with_sts_endpoint(Some(sts.to_owned()));
        if base {
            store.inject_for_test(
                UID,
                "agent",
                Credentials::session(
                    "ASIABASE".into(),
                    "s".into(),
                    "t".into(),
                    credsd_core::credentials::expires_in_seconds(3600),
                ),
            );
        }
        Daemon::with_caller(
            UID,
            DaemonConfig::default(),
            sources,
            Arc::new(store),
            encryption,
            std::path::PathBuf::from("/nonexistent/credsd-boundary-test"),
        )
    }

    async fn sts(first: (usize, String), second: Option<(usize, String)>) -> mockito::ServerGuard {
        let mut server = mockito::Server::new_async().await;
        server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex("credsd%20boundary".into()))
            .with_status(first.0)
            .with_header("content-type", "text/xml")
            .with_body(first.1)
            .create_async()
            .await;
        if let Some((status, body)) = second {
            server
                .mock("POST", "/")
                .match_body(mockito::Matcher::Regex("credsd%20scope".into()))
                .with_status(status)
                .with_header("content-type", "text/xml")
                .with_body(body)
                .create_async()
                .await;
        }
        server
    }

    #[tokio::test]
    async fn a_trial_with_no_base_session_reports_the_policy_unverified() {
        let found = trial(
            &daemon("http://127.0.0.1:9", false),
            UID,
            "agent",
            &policy(),
            "us-west-2",
        )
        .await
        .expect("no session is not a refusal");
        assert!(!found.verified && found.allows_further_scoping.is_none());
    }

    #[tokio::test]
    async fn a_trial_that_passes_both_layers_allows_further_scoping() {
        let server = sts((200, scoped_xml(1)), Some((200, scoped_xml(2)))).await;
        let found = trial(
            &daemon(&server.url(), true),
            UID,
            "agent",
            &policy(),
            "us-west-2",
        )
        .await
        .expect("accepted");
        assert!(found.verified);
        assert_eq!(found.allows_further_scoping, Some(true));
    }

    #[tokio::test]
    async fn a_pass_through_layer_denied_means_the_boundary_forbids_further_scoping() {
        let server = sts((200, scoped_xml(1)), Some((403, DENIED.to_owned()))).await;
        let found = trial(
            &daemon(&server.url(), true),
            UID,
            "agent",
            &policy(),
            "us-west-2",
        )
        .await
        .expect("stored with a warning, not refused");
        assert_eq!(found.allows_further_scoping, Some(false));
    }

    #[tokio::test]
    async fn a_pass_through_failure_that_says_nothing_about_the_policy_is_not_a_verdict() {
        let unavailable = r#"<ErrorResponse><Error><Code>ServiceUnavailable</Code><Message>x</Message></Error></ErrorResponse>"#;
        let server = sts((200, scoped_xml(1)), Some((503, unavailable.to_owned()))).await;
        let found = trial(
            &daemon(&server.url(), true),
            UID,
            "agent",
            &policy(),
            "us-west-2",
        )
        .await
        .expect("stored");
        assert!(found.verified);
        assert_eq!(found.allows_further_scoping, None);
    }

    #[tokio::test]
    async fn a_pass_through_failure_with_an_unrecognized_code_is_not_a_verdict() {
        let odd = r#"<ErrorResponse><Error><Type>Sender</Type><Code>SomethingNew</Code><Message>x</Message></Error></ErrorResponse>"#;
        let server = sts((200, scoped_xml(1)), Some((400, odd.to_owned()))).await;
        let found = trial(
            &daemon(&server.url(), true),
            UID,
            "agent",
            &policy(),
            "us-west-2",
        )
        .await
        .expect("stored");
        assert_eq!(
            found.allows_further_scoping, None,
            "only STS's own denial is a verdict"
        );
    }

    #[test]
    fn the_trial_report_is_what_a_replace_approver_reads() {
        let report = |verified, allows_further_scoping| {
            trial_report(
                "agent",
                &Trial {
                    verified,
                    allows_further_scoping,
                },
            )
        };
        let forbids = report(true, Some(false));
        assert!(forbids.contains("verified with AWS") && forbids.contains("does not allow"));
        assert!(report(true, None).contains("was not verified"));
        assert!(report(false, None).starts_with("not verified with AWS"));
    }

    #[tokio::test]
    async fn a_refused_trial_stores_nothing_and_says_how_to_fix_it() {
        let server = sts((403, DENIED.to_owned()), None).await;
        let refused = match trial(
            &daemon(&server.url(), true),
            UID,
            "agent",
            &policy(),
            "us-west-2",
        )
        .await
        {
            Err(e) => e,
            Ok(_) => panic!("a refused policy must fail the method"),
        };
        assert_eq!(refused.domain_code(), Some(DomainCode::ScopeDenied));
        assert!(
            refused.message.contains("Nothing was stored"),
            "{}",
            refused.message
        );
        let remediation = refused.remediation().expect("remediation");
        assert!(
            remediation.contains("arn:aws:sts::1:assumed-role/D/a")
                && remediation.contains("then set the boundary again"),
            "{remediation}"
        );
    }
}
