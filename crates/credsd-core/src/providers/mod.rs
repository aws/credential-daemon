//! Credential provider trait and implementations.

pub mod aws_login;
pub mod client_credentials;
pub mod iam_user;
pub mod jwt;
#[cfg(feature = "jwt-bearer")]
pub mod jwt_bearer;
pub mod oauth;
pub mod roles_anywhere;
pub mod scope;
pub mod sso;
pub mod static_secret;

use crate::credentials::Credentials;
use crate::error::{DaemonError, Result};
use crate::log::escape_log;
use async_trait::async_trait;
use tracing::debug;

/// An SDK failure as a record must name it: the service's own message where there is one, its
/// error code where it sent no message, and otherwise the operation, what the SDK called the
/// failure, and the cause at the end of the error's source chain — without that last part a DNS
/// failure, a refused connection, a TLS failure and a rejecting proxy all read "dispatch failure".
/// The full chain goes to the debug log rather than into the message.
///
/// Here rather than in one provider because the STS call the `aws-login` sign-in check and the
/// Identity Center audit lookup share is worded through it from both.
///
/// A service that answered with a refusal gets [`DaemonError::ProviderRefused`]; everything else —
/// throttling, a 5xx, an unreachable endpoint, a response that would not parse — stays retryable.
pub(crate) fn sdk_failure<E>(
    operation: &str,
    e: aws_sdk_sts::error::SdkError<E, aws_sdk_sts::config::http::HttpResponse>,
) -> DaemonError
where
    E: aws_sdk_sts::error::ProvideErrorMetadata + std::error::Error + 'static,
{
    use aws_sdk_sts::error::{DisplayErrorContext, SdkError};
    let service = match &e {
        SdkError::ServiceError(context) => Some((context.err(), context.raw().status().as_u16())),
        _ => None,
    };
    let refused = match service {
        // A 5xx is the service failing and a 429 is throttling, whatever the error was named.
        Some((service, status)) => {
            status < 500
                && status != 429
                && service.code().is_some_and(|code| !transient_code(code))
        }
        None => false,
    };
    let message = match service {
        Some((service, _)) => match (service.message(), service.code()) {
            (Some(message), _) => message.to_owned(),
            (None, Some(code)) => format!("{operation} failed: {code}"),
            (None, None) => format!("{operation} failed: {e}"),
        },
        None => {
            debug!(operation, chain = %escape_log(DisplayErrorContext(&e)), "AWS SDK call failed");
            let mut cause: &dyn std::error::Error = &e;
            while let Some(next) = cause.source() {
                cause = next;
            }
            format!("{operation} failed: {e}: {cause}")
        }
    };
    if refused {
        DaemonError::provider_refused(message)
    } else {
        DaemonError::provider(message)
    }
}

/// Whether an AWS error code means "the same call can succeed later".
///
/// The throttling and transient codes of `aws_runtime::retries::classifiers`, which is what the
/// SDK itself retries on, plus the per-operation additions STS makes and the server-fault
/// spellings the services use. Every other code is a refusal.
///
/// `InvalidIdentityToken` and `ExpiredTokenException` are here because the remedy AWS documents
/// for them is a fresh identity token and another attempt, which is what the next renewal does on
/// its own.
pub(crate) fn transient_code(code: &str) -> bool {
    matches!(
        code,
        "Throttling"
            | "ThrottlingException"
            | "ThrottledException"
            | "RequestThrottled"
            | "RequestThrottledException"
            | "TooManyRequestsException"
            | "ProvisionedThroughputExceededException"
            | "TransactionInProgressException"
            | "RequestLimitExceeded"
            | "BandwidthLimitExceeded"
            | "LimitExceededException"
            | "PriorRequestNotComplete"
            | "EC2ThrottledException"
            | "SlowDown"
            | "SlowDownException"
            | "RequestTimeout"
            | "RequestTimeoutException"
            | "IDPCommunicationError"
            | "InvalidIdentityToken"
            | "ExpiredTokenException"
            | "ServiceUnavailable"
            | "ServiceFailure"
            | "InternalFailure"
            | "InternalError"
            | "InternalServerError"
            | "InternalServerException"
    )
}

/// A credential source and its renewal capability.
///
/// The daemon renews credentials from two positions the trait must keep apart: the
/// background refresh loop and an on-demand cache miss, both *unattended*, and the
/// foreground setup command, which may run an *interactive* auth process (device-code,
/// MFA, a pasted key). Sources differ in whether the unattended positions can renew at
/// all:
///
/// - **Renewable** — a fresh credential is obtainable without a human. The provider
///   returns a [`Renewer`] from [`renewer`](CredentialProvider::renewer); the store renews
///   it in the background and on a miss. SSO (refresh-token grant) and a brokered IAM key
///   (re-mint) are both renewable.
/// - **Re-auth-only** — the only path to a new credential is the provider's full auth
///   process, so every renewal must go through it. The provider returns `None`; the store
///   never renews it unattended, and a miss surfaces a re-auth error instead of silently
///   launching an interactive flow.
///
/// The interactive process itself is deliberately absent from this trait: its inputs and
/// outputs are provider-specific (SSO selects an account/role; a key source reads a
/// secret), so it lives in `bootstrap`, not behind a shared signature.
pub trait CredentialProvider: Send + Sync {
    /// The unattended renewal capability, or `None` for a re-auth-only source.
    fn renewer(&self) -> Option<&dyn Renewer>;

    /// The unattended renewal for another account and role of the same sign-in, or `None` for a
    /// source with no such choice. Only `aws-idc-sso` has one (credential-retrieval-api
    /// Requirement 17).
    fn role_renewer<'a>(
        &'a self,
        _account_id: &'a str,
        _role_name: &'a str,
    ) -> Option<Box<dyn Renewer + 'a>> {
        None
    }

    fn mode_name(&self) -> &'static str;
}

/// Unattended credential renewal: an "unattended renewer". A provider implements this only
/// when it can produce a fresh credential with **no user interaction** — that is what makes
/// it safe for the background loop and on-demand misses to call. Providers whose only path
/// to a new credential is an interactive auth flow do not implement it.
#[async_trait]
pub trait Renewer: Send + Sync {
    async fn renew(&self) -> Result<Renewed>;
}

/// Outcome of an unattended renewal.
///
/// Three-valued on purpose: a `Renewer` can succeed, *or* discover that its unattended path
/// is exhausted and only an interactive re-auth can proceed. That second case is not an
/// error — nothing failed — so it is a distinct `Ok` variant, not `Err`. `Err` stays
/// reserved for transient failures the caller should retry (network, throttling).
///
#[derive(Debug)]
pub enum Renewed {
    /// Fresh credentials, ready to serve and cache.
    Ready(Credentials),
    /// The unattended path is spent (SSO refresh token expired, MFA session lapsed); a human
    /// must re-authenticate. The provider says *what input that takes* via [`ReauthInput`], so
    /// a consumer can prompt correctly without knowing which provider it is talking to.
    ReauthRequired(ReauthInput),
}

/// What the provider needs from the user to re-authenticate. The producing provider chooses
/// the variant — this is the "type needed from the user", defined at the source rather than
/// inferred by the caller. It enumerates *interaction shapes* (not provider kinds), so a new
/// provider usually reuses one; a genuinely new interaction is the only reason to extend it.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ReauthInput {
    /// The provider drives an out-of-band flow (e.g. SSO device authorization in a browser);
    /// nothing is typed at the terminal.
    Browser,
    /// The user must enter a code read off a device (MFA TOTP). `label` names what to prompt.
    Code { label: String },
}

impl ReauthInput {
    /// Stable tag for structured logs.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Browser => "browser",
            Self::Code { .. } => "code",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_sdk_sts::config::http::HttpResponse;
    use aws_sdk_sts::error::{ConnectorError, ErrorMetadata, SdkError};
    use aws_smithy_types::body::SdkBody;

    fn raw(status: u16) -> HttpResponse {
        HttpResponse::new(status.try_into().expect("a status code"), SdkBody::empty())
    }

    fn dispatch_failure() -> SdkError<ErrorMetadata, HttpResponse> {
        SdkError::dispatch_failure(ConnectorError::io(Box::new(std::io::Error::other(
            "tcp connect refused",
        ))))
    }

    /// A failure with no service error has no upstream reason to carry, so it is named by the
    /// operation, what the SDK called it, and the cause at the end of its chain — the only part
    /// that tells a refused connection from a DNS or TLS failure, all of which the SDK calls a
    /// "dispatch failure". The chain itself stays in the debug log.
    #[test]
    fn a_failure_with_no_service_error_is_named_by_its_cause() {
        let reason = sdk_failure("get_caller_identity", dispatch_failure()).to_string();
        assert!(
            reason.contains("get_caller_identity")
                && reason.contains("dispatch failure")
                && reason.contains("tcp connect refused"),
            "the transport failure names its cause: {reason}"
        );
        assert!(
            reason.lines().count() == 1 && reason.len() < 120,
            "and stays one short line: {reason}"
        );

        let refused = SdkError::service_error(
            ErrorMetadata::builder()
                .message("No access to the role 'AdminAccess'")
                .build(),
            raw(400),
        );
        let reason = sdk_failure("get_caller_identity", refused).to_string();
        assert!(
            reason.contains("No access to the role 'AdminAccess'"),
            "and a service error still speaks for itself: {reason}"
        );

        let unspoken = SdkError::service_error(
            ErrorMetadata::builder()
                .code("InvalidClientTokenId")
                .build(),
            raw(403),
        );
        let reason = sdk_failure("get_caller_identity", unspoken).to_string();
        assert!(
            reason.contains("InvalidClientTokenId"),
            "a service error that sent no message keeps its code: {reason}"
        );
    }

    fn classify(code: Option<&str>, status: u16) -> DaemonError {
        let mut meta = ErrorMetadata::builder().message("because");
        if let Some(code) = code {
            meta = meta.code(code);
        }
        sdk_failure(
            "get_session_token",
            SdkError::service_error(meta.build(), raw(status)),
        )
    }

    /// A service that refused what was presented is permanent, and a service that could not answer
    /// yet is not. The codes below are what the sign-in paths actually meet — a start URL no
    /// instance serves, a key pair AWS does not recognize, an MFA code it rejects.
    #[test]
    fn a_refusal_and_an_outage_are_told_apart() {
        for code in [
            "InvalidRequestException",
            "InvalidClientException",
            "UnauthorizedClientException",
            "InvalidClientTokenId",
            "SignatureDoesNotMatch",
            "AccessDenied",
            "AccessDeniedException",
        ] {
            assert!(
                matches!(classify(Some(code), 400), DaemonError::ProviderRefused(_)),
                "{code} is a refusal: no retry changes it"
            );
        }

        // Every code `transient_code` holds, in its order, so the two read as the one list they
        // are: dropping an arm there fails here.
        for code in [
            "Throttling",
            "ThrottlingException",
            "ThrottledException",
            "RequestThrottled",
            "RequestThrottledException",
            "TooManyRequestsException",
            "ProvisionedThroughputExceededException",
            "TransactionInProgressException",
            "RequestLimitExceeded",
            "BandwidthLimitExceeded",
            "LimitExceededException",
            "PriorRequestNotComplete",
            "EC2ThrottledException",
            "SlowDown",
            "SlowDownException",
            "RequestTimeout",
            "RequestTimeoutException",
            "IDPCommunicationError",
            "InvalidIdentityToken",
            "ExpiredTokenException",
            "ServiceUnavailable",
            "ServiceFailure",
            "InternalFailure",
            "InternalError",
            "InternalServerError",
            "InternalServerException",
        ] {
            assert!(
                matches!(classify(Some(code), 400), DaemonError::Provider(_)),
                "{code} is worth retrying"
            );
        }

        // A 5xx is the service failing and a 429 is throttling, whatever the error was named, so
        // the status is the backstop for a code the list does not hold.
        assert!(matches!(
            classify(Some("SomeUnlistedFault"), 503),
            DaemonError::Provider(_)
        ));
        assert!(matches!(
            classify(Some("SomeUnlistedThrottle"), 429),
            DaemonError::Provider(_)
        ));

        // Nothing the daemon can read as a refusal stays retryable: it has no evidence the input
        // is wrong, so it must not tell the user to change it.
        assert!(matches!(classify(None, 400), DaemonError::Provider(_)));
        assert!(matches!(
            sdk_failure("get_session_token", dispatch_failure()),
            DaemonError::Provider(_)
        ));
    }
}
