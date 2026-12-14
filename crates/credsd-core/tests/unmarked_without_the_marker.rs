//! Telemetry Requirement 8.2: a process with no marker installed makes outbound calls that are
//! unmarked and otherwise identical, with no fallback or placeholder marker substituted.
//!
//! Its own test binary because `user_agent::MARKER` is process-global and set once, so a test
//! that asserts the uninstalled state cannot share a binary with one that installs it. Nothing
//! here calls `user_agent::init`, which is what `creds` and any other non-serving process do.

use std::sync::{Arc, Mutex};

use credsd_core::credentials::{expires_in_seconds, CredentialData, Credentials};
use credsd_core::policy::PolicyDocument;
use credsd_core::providers::scope::{apply, description, Layer, Target};

const SCOPED_XML: &str = r#"<GetScopedCredentialsResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetScopedCredentialsResult><Credentials><AccessKeyId>ASIASCOPED</AccessKeyId><SecretAccessKey>scoped-secret</SecretAccessKey><SessionToken>scoped-token</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials><SessionInfo><ScopedSessionId>AROA:alice</ScopedSessionId><Arn>arn:aws:sts::111111111111:assumed-role/Dev/alice</Arn></SessionInfo><ScopedPoliciesCount>1</ScopedPoliciesCount></GetScopedCredentialsResult><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></GetScopedCredentialsResponse>"#;

#[tokio::test]
async fn an_uninstalled_marker_leaves_the_call_unmarked_and_working() {
    let mut server = mockito::Server::new_async().await;
    let seen = Arc::new(Mutex::new(None));
    let sink = Arc::clone(&seen);
    let mock = server
        .mock("POST", "/")
        .with_header("content-type", "text/xml")
        .with_body_from_request(move |req| {
            *sink.lock().unwrap() = req
                .header("user-agent")
                .first()
                .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
            SCOPED_XML.as_bytes().to_vec()
        })
        .create_async()
        .await;

    let policy = PolicyDocument::parse(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"*"}]}"#,
    )
    .expect("valid policy");
    let session = Credentials::session(
        "ASIABASE".into(),
        "base-secret".into(),
        "base-token".into(),
        expires_in_seconds(3600),
    );
    let narrowed = apply(
        &session,
        &Target {
            region: "us-west-2",
            endpoint: Some(&server.url()),
        },
        &policy,
        &description(Layer::Boundary, "agent-ro", &policy),
        1,
    )
    .await
    .expect("the call succeeds unmarked");
    mock.assert_async().await;

    match &narrowed.data {
        CredentialData::SessionCredentials { access_key, .. } => {
            assert_eq!(access_key, "ASIASCOPED")
        }
        other => panic!("{other:?}"),
    }
    let ua = seen
        .lock()
        .unwrap()
        .take()
        .expect("the SDK sent a user agent");
    assert!(
        !ua.contains("credsd"),
        "no marker is installed, yet one reached the endpoint: {ua}"
    );
}
