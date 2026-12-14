//! The usage-attribution marker the daemon carries on its own outbound AWS calls.

use aws_sdk_sts::config::FrameworkMetadata;
use std::sync::OnceLock;

static MARKER: OnceLock<FrameworkMetadata> = OnceLock::new();

fn marker_version(version: &str, system: bool) -> String {
    format!("{version}+{}", if system { "system" } else { "user" })
}

/// Install the marker for this process, with the version of the `credsd` binary. Called once,
/// from `credsd serve`.
pub fn init(version: &str, system: bool) {
    match FrameworkMetadata::new("credsd", Some(marker_version(version, system))) {
        Ok(md) => {
            let _ = MARKER.set(md);
        }
        Err(e) => tracing::warn!(
            error = %e,
            "usage-attribution marker rejected; outbound calls go unmarked"
        ),
    }
}

/// The marker as SDK framework metadata, which renders as `lib/credsd/<version>+<scope>`, or
/// `None` outside the daemon.
pub(crate) fn framework_metadata() -> Option<FrameworkMetadata> {
    MARKER.get().cloned()
}

/// The bare `credsd/<version>+<scope>` token the Roles Anywhere path sends as its whole
/// `User-Agent`, or `None` outside the daemon.
pub(crate) fn token() -> Option<String> {
    MARKER
        .get()
        .and_then(|md| md.version().map(|v| format!("{}/{}", md.name(), v)))
}

/// `MARKER` is process-global and set once, so every test in one binary installs this value.
#[cfg(test)]
pub(crate) fn init_for_tests() {
    init("0.0.0-test", true);
}

/// Matches the `lib/` segment an SDK client sends. The version's `.` and `+` are escaped, or as
/// a regex they would match any character and a repetition.
#[cfg(test)]
pub(crate) fn marked_user_agent() -> mockito::Matcher {
    let marker = token().expect("init_for_tests ran first");
    mockito::Matcher::Regex(format!(
        "lib/{}",
        marker.replace('.', r"\.").replace('+', r"\+")
    ))
}

#[cfg(test)]
mod tests {
    use super::{framework_metadata, init_for_tests, marker_version, token, FrameworkMetadata};

    #[test]
    fn the_token_is_the_version_and_the_scope_word_alone() {
        for (system, scope) in [(true, "system"), (false, "user")] {
            let version = marker_version("1.2.3", system);
            let md =
                FrameworkMetadata::new("credsd", Some(version.clone())).expect("marker validates");
            assert_eq!(
                format!("{}/{}", md.name(), md.version().unwrap_or_default()),
                format!("credsd/1.2.3+{scope}")
            );
            assert!(
                !version.contains(std::env::consts::OS),
                "{version} reports the host operating system"
            );
        }

        init_for_tests();
        let md = framework_metadata().expect("the marker initialises");
        assert_eq!(md.name(), "credsd");
        assert_eq!(md.version(), Some("0.0.0-test+system"));
        assert_eq!(token().as_deref(), Some("credsd/0.0.0-test+system"));
    }
}
