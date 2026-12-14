//! One scope layer: a `sts:GetScopedCredentials` call that narrows a session by one policy
//! document (`scoped-credentials` Requirements 5-8, design Decision 6).

use std::time::Duration;

use aws_sdk_sts::config::{timeout::TimeoutConfig, BehaviorVersion, Credentials as Signer, Region};
use aws_sdk_sts::error::{ProvideErrorMetadata as _, SdkError};
use chrono::DateTime;

use crate::credentials::{CredentialData, Credentials};
use crate::policy::PolicyDocument;

/// Which policy a layer applies, as error data and the layer description name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    Boundary,
    Scope,
}

impl Layer {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Boundary => "boundary",
            Self::Scope => "scope",
        }
    }
}

/// The `ScopedSessionDescription` for a layer: names credsd, the layer, the credential, and 16
/// hex digits of the policy digest, and nothing a caller supplied (Requirements 7.1, 7.2).
pub fn description(layer: Layer, credential: &str, policy: &PolicyDocument) -> String {
    format!(
        "credsd {} {credential} sha256:{}",
        layer.as_str(),
        policy.short_digest()
    )
}

/// Why a layer failed. Every variant fails the request; none serves a broader session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// STS refused the call. `principal` is the ARN STS's message named, when it named one.
    AccessDenied {
        principal: Option<String>,
    },
    /// STS refused a layer past the session's scope-layer limit.
    DepthExceeded,
    /// STS reported a layer count other than the one the daemon applied (Requirement 5.4).
    UnexpectedDepth {
        reported: Option<i32>,
    },
    Malformed,
    PackedTooLarge,
    /// STS rejected the calling session itself as invalid or expired. The base session is
    /// discarded, and the user signs in again unless the source can renew unattended.
    InvalidSession,
    /// STS did not answer, after the SDK's own retries. Retryable.
    Unavailable,
}

/// A failed layer: the cause, and the STS error code when STS gave one. STS's message is never
/// kept beyond the principal extracted from it, so no text of STS's reaches a log or a caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerError {
    pub failure: Failure,
    pub sts_code: Option<String>,
}

impl LayerError {
    /// The wire `reason`, for the failures that carry one (Requirement 6.2).
    pub fn reason(&self) -> Option<&'static str> {
        Some(match self.failure {
            Failure::AccessDenied { .. } => "access_denied",
            Failure::DepthExceeded => "depth_exceeded",
            Failure::UnexpectedDepth { .. } => "unexpected_depth",
            Failure::Malformed => "malformed",
            Failure::PackedTooLarge => "packed_too_large",
            Failure::InvalidSession | Failure::Unavailable => return None,
        })
    }
}

/// Where a layer's call goes. `endpoint` replaces the regional endpoint, for tests.
#[derive(Debug, Clone)]
pub struct Target<'a> {
    pub region: &'a str,
    pub endpoint: Option<&'a str>,
}

/// Applies `policy` to `session` as one layer and returns the narrowed session. `layers` is how
/// many scope layers the result must carry: one for the first layer the daemon applies, two for
/// the second. The call is made with `session`'s own credentials, so `session`'s policies are
/// what authorize it (Requirement 5.5). `DurationSeconds` is never sent, so the result expires
/// with `session` (Requirement 2.5).
pub async fn apply(
    session: &Credentials,
    target: &Target<'_>,
    policy: &PolicyDocument,
    description: &str,
    layers: i32,
) -> Result<Credentials, LayerError> {
    let CredentialData::SessionCredentials {
        access_key,
        secret_key,
        session_token,
    } = &session.data
    else {
        return Err(LayerError {
            failure: Failure::InvalidSession,
            sts_code: None,
        });
    };
    let signer = Signer::new(
        access_key.clone(),
        secret_key.clone(),
        Some(session_token.clone()),
        None,
        "credsd-scope",
    );
    let mut conf = aws_sdk_sts::Config::builder()
        .region(Region::new(target.region.to_owned()))
        .credentials_provider(signer)
        .behavior_version(BehaviorVersion::latest())
        .timeout_config(
            TimeoutConfig::builder()
                .operation_timeout(Duration::from_secs(30))
                .connect_timeout(Duration::from_secs(10))
                .read_timeout(Duration::from_secs(30))
                .build(),
        );
    if let Some(md) = crate::user_agent::framework_metadata() {
        conf.push_framework_metadata(md);
    }
    if let Some(endpoint) = target.endpoint {
        conf = conf.endpoint_url(endpoint);
    }
    let out = aws_sdk_sts::Client::from_conf(conf.build())
        .get_scoped_credentials()
        .policy(policy.normal_form())
        .scoped_session_description(description)
        .send()
        .await
        .map_err(classify)?;

    if out.scoped_policies_count() != Some(layers) {
        return Err(LayerError {
            failure: Failure::UnexpectedDepth {
                reported: out.scoped_policies_count(),
            },
            sts_code: None,
        });
    }
    let creds = out.credentials().ok_or(LayerError {
        failure: Failure::UnexpectedDepth { reported: None },
        sts_code: None,
    })?;
    // A narrowed session never outlives the one it narrows.
    let stated = DateTime::from_timestamp(creds.expiration().secs(), 0);
    let mut narrowed = Credentials::session(
        creds.access_key_id().to_owned(),
        creds.secret_access_key().to_owned(),
        creds.session_token().to_owned(),
        crate::credentials::expires_in_seconds(0),
    );
    narrowed.expires_at = match (stated, session.expires_at) {
        (Some(stated), Some(base)) => Some(stated.min(base)),
        (stated, base) => stated.or(base),
    };
    Ok(narrowed)
}

fn classify(
    e: SdkError<
        aws_sdk_sts::operation::get_scoped_credentials::GetScopedCredentialsError,
        aws_sdk_sts::config::http::HttpResponse,
    >,
) -> LayerError {
    let unavailable = LayerError {
        failure: Failure::Unavailable,
        sts_code: None,
    };
    let (service, status) = match &e {
        SdkError::ServiceError(ctx) => (ctx.err(), ctx.raw().status().as_u16()),
        SdkError::TimeoutError(_) | SdkError::DispatchFailure(_) => return unavailable,
        // A request the client could not build, or a response it could not read, says nothing
        // about the policy or the principal, so it is not reported as a refusal of either. It still
        // fails closed: nothing is served (Requirements 3.6, 6.2).
        _ => return unavailable,
    };
    let code = service.code().map(str::to_owned);
    let failure = match code.as_deref() {
        Some("MalformedPolicyDocument") => Failure::Malformed,
        Some("PackedPolicyTooLarge") => Failure::PackedTooLarge,
        Some("InvalidSubjectCredentials" | "ExpiredToken" | "InvalidClientTokenId") => {
            Failure::InvalidSession
        }
        Some(code) if super::transient_code(code) => Failure::Unavailable,
        _ if status >= 500 => Failure::Unavailable,
        // No STS error code: the SDK could not read what came back, so STS refused nothing.
        None => Failure::Unavailable,
        Some("AccessDenied" | "AccessDeniedException")
            if service.message().is_some_and(cites_layer_limit) =>
        {
            Failure::DepthExceeded
        }
        // Every other refusal fails closed as a denial: retrying a refusal does not change it.
        _ => Failure::AccessDenied {
            principal: service.message().and_then(principal),
        },
    };
    LayerError {
        failure,
        sts_code: code,
    }
}

/// The documentation says a fourth layer is denied but not with which code, so the limit is
/// recognized by its wording (design Open Questions). Anything else reads as a plain denial,
/// which fails just as closed.
fn cites_layer_limit(message: &str) -> bool {
    let m = message.to_ascii_lowercase();
    m.contains("scope") && (m.contains("maximum") || m.contains("limit") || m.contains("layers"))
}

/// The ARN in `User: <arn> is not authorized to perform: …`, and only an ARN.
fn principal(message: &str) -> Option<String> {
    let rest = message.split_once("User: ")?.1;
    let arn = rest.split_whitespace().next()?;
    (arn.starts_with("arn:")
        && arn
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ":/-_.+=,@".contains(c)))
    .then(|| arn.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Credentials {
        Credentials::session(
            "ASIABASE".into(),
            "base-secret".into(),
            "base-token".into(),
            DateTime::from_timestamp(4_000_000_000, 0).expect("in range"),
        )
    }

    fn policy() -> PolicyDocument {
        PolicyDocument::parse(
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"*"}]}"#,
        )
        .expect("valid")
    }

    fn scoped_xml(count: i32) -> String {
        format!(
            r#"<GetScopedCredentialsResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetScopedCredentialsResult><Credentials><AccessKeyId>ASIASCOPED</AccessKeyId><SecretAccessKey>scoped-secret</SecretAccessKey><SessionToken>scoped-token</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials><SessionInfo><ScopedSessionId>AROA:alice</ScopedSessionId><Arn>arn:aws:sts::111111111111:assumed-role/Dev/alice</Arn></SessionInfo><ScopedPoliciesCount>{count}</ScopedPoliciesCount></GetScopedCredentialsResult><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></GetScopedCredentialsResponse>"#
        )
    }

    fn error_xml(code: &str, message: &str) -> String {
        format!(
            r#"<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>{code}</Code><Message>{message}</Message></Error><RequestId>r</RequestId></ErrorResponse>"#
        )
    }

    async fn call(server: &mockito::ServerGuard, layers: i32) -> Result<Credentials, LayerError> {
        let target = Target {
            region: "us-west-2",
            endpoint: Some(&server.url()),
        };
        let policy = policy();
        apply(
            &base(),
            &target,
            &policy,
            &description(Layer::Boundary, "agent-ro", &policy),
            layers,
        )
        .await
    }

    #[tokio::test]
    async fn a_layer_sends_the_normal_form_and_description_and_no_duration() {
        crate::user_agent::init_for_tests();
        let mut server = mockito::Server::new_async().await;
        let policy = policy();
        let mock = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::AllOf(vec![
                mockito::Matcher::Regex("Action=GetScopedCredentials".into()),
                mockito::Matcher::UrlEncoded("Policy".into(), policy.normal_form().into()),
                mockito::Matcher::UrlEncoded(
                    "ScopedSessionDescription".into(),
                    description(Layer::Boundary, "agent-ro", &policy),
                ),
            ]))
            .match_header("user-agent", crate::user_agent::marked_user_agent())
            .with_header("content-type", "text/xml")
            .with_body(scoped_xml(1))
            .create_async()
            .await;
        let narrowed = call(&server, 1).await.expect("narrowed");
        mock.assert_async().await;
        match &narrowed.data {
            CredentialData::SessionCredentials { access_key, .. } => {
                assert_eq!(access_key, "ASIASCOPED")
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            narrowed.expires_at,
            base().expires_at,
            "never outlives the session it narrows"
        );
        let unexpected_duration = server
            .mock("POST", "/")
            .match_body(mockito::Matcher::Regex("DurationSeconds".into()))
            .expect(0)
            .create_async()
            .await;
        call(&server, 1).await.ok();
        unexpected_duration.assert_async().await;
    }

    #[tokio::test]
    async fn a_layer_count_other_than_the_one_applied_fails_closed() {
        let mut server = mockito::Server::new_async().await;
        server
            .mock("POST", "/")
            .with_header("content-type", "text/xml")
            .with_body(scoped_xml(2))
            .create_async()
            .await;
        let err = call(&server, 1).await.expect_err("refused");
        assert_eq!(err.failure, Failure::UnexpectedDepth { reported: Some(2) });
        assert_eq!(err.reason(), Some("unexpected_depth"));
    }

    async fn refused(code: &str, message: &str, status: usize) -> LayerError {
        let mut server = mockito::Server::new_async().await;
        server
            .mock("POST", "/")
            .with_status(status)
            .with_header("content-type", "text/xml")
            .with_body(error_xml(code, message))
            .create_async()
            .await;
        call(&server, 1).await.expect_err("refused")
    }

    #[tokio::test]
    async fn sts_refusals_map_onto_their_causes() {
        let denied = refused(
            "AccessDenied",
            "User: arn:aws:sts::111111111111:assumed-role/Dev/alice is not authorized to perform: sts:GetScopedCredentials",
            403,
        )
        .await;
        assert_eq!(
            denied.failure,
            Failure::AccessDenied {
                principal: Some("arn:aws:sts::111111111111:assumed-role/Dev/alice".into())
            }
        );
        assert_eq!(denied.sts_code.as_deref(), Some("AccessDenied"));

        let malformed = refused("MalformedPolicyDocument", "Syntax errors in policy", 400).await;
        assert_eq!(malformed.reason(), Some("malformed"));
        let packed = refused("PackedPolicyTooLarge", "too large", 400).await;
        assert_eq!(packed.reason(), Some("packed_too_large"));
        let expired = refused(
            "ExpiredToken",
            "The security token included is expired",
            400,
        )
        .await;
        assert_eq!(expired.failure, Failure::InvalidSession);
        let invalid = refused("InvalidSubjectCredentials", "not valid", 400).await;
        assert_eq!(invalid.failure, Failure::InvalidSession);
        let depth = refused(
            "AccessDenied",
            "Session already has the maximum number of scope down policies",
            403,
        )
        .await;
        assert_eq!(depth.reason(), Some("depth_exceeded"));
        let other = refused("SomethingNew", "whatever", 400).await;
        assert_eq!(other.failure, Failure::AccessDenied { principal: None });
        assert_eq!(other.sts_code.as_deref(), Some("SomethingNew"));
    }

    /// A response the client cannot read says nothing about the policy, so it is no refusal.
    #[tokio::test]
    async fn an_unreadable_response_is_unavailable_not_a_denial() {
        let mut server = mockito::Server::new_async().await;
        server
            .mock("POST", "/")
            .with_status(200)
            .with_header("content-type", "text/xml")
            .with_body("<not-sts/>")
            .create_async()
            .await;
        let err = call(&server, 1).await.expect_err("unreadable");
        assert_eq!(err.failure, Failure::Unavailable);
    }

    #[tokio::test]
    async fn a_service_failure_after_retries_is_unavailable_not_a_verdict() {
        let unavailable = refused("ServiceUnavailable", "down", 503).await;
        assert_eq!(unavailable.failure, Failure::Unavailable);
        assert_eq!(unavailable.reason(), None);
    }

    #[test]
    fn the_description_names_credsd_the_layer_the_credential_and_16_hex_digits() {
        let policy = policy();
        let d = description(Layer::Scope, "agent-ro", &policy);
        assert_eq!(
            d,
            format!(
                "credsd scope agent-ro sha256:{}",
                policy.digest().chars().skip(7).take(16).collect::<String>()
            )
        );
        let longest = description(Layer::Boundary, &"a".repeat(64), &policy);
        assert!(longest.len() <= 104 && longest.len() <= 256);
    }

    #[test]
    fn only_an_arn_is_taken_from_a_denial_message() {
        assert_eq!(
            principal("User: arn:aws:iam::1:user/x is not authorized"),
            Some("arn:aws:iam::1:user/x".into())
        );
        assert_eq!(principal("User: <script> is not authorized"), None);
        assert_eq!(principal("no principal here"), None);
    }
}
