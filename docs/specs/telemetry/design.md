---
status: draft
created: 2026-12-04
---

# Design: Telemetry

**Requirements:** [requirements.md](requirements.md)

## Shape

One module, `crates/credsd-core/src/user_agent.rs`, owns the marker. It holds a write-once
`OnceLock` that `cmd_serve` fills with the daemon crate's version and the install scope, and
exposes two accessors:

- `framework_metadata() -> Option<FrameworkMetadata>` for SDK clients, which the SDK renders
  as `lib/credsd/<version>+<scope>` in every user-agent header it sends.
- `token() -> Option<String>` for the Roles Anywhere path, which sends the bare
  `credsd/<version>+<scope>` as its whole `User-Agent`.

Both return `None` in any process that has not installed the marker — the `creds` client and
every test that does not install it — so no call site carries a fallback.

Six SDK clients push the framework metadata onto their config builder. The Roles Anywhere path
has no SDK client: the vendored signing helper takes the token through a `user_agent` field on
`SignRequestInput` and sends it as a header outside the signature.

There is no new dependency, no reporting path, no persisted state, and no configuration key.

## Decisions

### 1. Framework metadata, not app name

The SDK offers two customer-facing user-agent slots. `AppName` renders as `app/<name>` and is
`StoreReplace`. `FrameworkMetadata` renders as `lib/<name>/<version>` and is `StoreAppend`; its
own documentation says it exists "so that third-party libraries built on top of the AWS SDK can
self-identify in requests they make".

Three reasons, in order of weight:

**Field ownership.** `app/` names the application a call is made *for*. credsd's whole purpose
is to serve credentials to other people's applications, and its configuration vocabulary treats
the application id as a consumer-side value it hands over (`sdk.sdk_ua_app_id`, as
`AWS_SDK_UA_APP_ID` or the `sdk_ua_app_id` AWS config key). A tool that fills that slot on its
own calls is claiming a slot it exists to pass through. `lib/` is the slot for a tool built on
the SDK, which is what credsd is when it calls STS.

**Separate fields.** `FrameworkMetadata` keeps name and version as distinct fields, so the
marker is `("credsd", "0.2.0+user")` rather than one opaque string that a reader has to split on
a convention credsd invented.

**Append, not replace.** `StoreAppend` means the marker cannot displace, and cannot be displaced
by, any other identification in the user agent. `StoreReplace` would make the last writer win.

What is *not* a reason: "it avoids shadowing an operator-configured `AWS_SDK_UA_APP_ID`". credsd
builds every client from `Config::builder()` rather than `aws_config::defaults()`, so these
clients never read that environment variable, and setting the app name on them could not shadow
anything. The ownership argument above is the real one; it does not depend on a shadowing risk
that was never present. Recording that here so the decision is not later "corrected" on a
premise that was never true.

### 2. No operating-system component

The SDK already emits its own `os/<os>` segment, so an OS component in the token would be
duplicated on every SDK path. The Roles Anywhere path has no `os/` segment, so dropping the
component does cost platform visibility there.

Three options, and why the third wins:

| Option | SDK paths | Roles Anywhere path | Marker |
|---|---|---|---|
| Keep OS in the token | OS reported twice | OS reported | Two conventions if later trimmed |
| Keep OS only on the bare token | OS reported once | OS reported | Two different tokens |
| Drop OS | OS reported once, by the SDK | OS not reported | One token |

Platform breakdown has no stated consumer. One token does: it is one pattern to search for and
one thing to explain. Where the operating system matters on SDK paths it is already there, from
the SDK, in the segment meant for it.

The cost is named in Requirement 2.5 rather than hedged against, and reversing it is a two-way
door: the version field's charset already admits a further component.

### 3. Install scope as semver build metadata

Install scope — whether this daemon runs as the system service — is the one runtime fact worth
reporting, because it says which install mode a build is actually run in.

It goes in the version field as `+<scope>`, not in the name field. Putting it in the name
(`credsd-user`, `credsd-system`) would split credsd's calls across two names, so no single name
matches them all. Semver build metadata is ignored in version comparison, which is the right
ordering property: `0.2.0+user` and `0.2.0+system` are the same version, because they are.

The accepted cost: a consumer that parses the version with a strict semver parser and
normalises it will silently drop `+user`. Nothing is allowed to depend on scope surviving —
name and version alone attribute a call to credsd (Requirement 2.1), and scope is additional
detail. The character is legal in both the `FrameworkMetadata` and `AppName` charsets
(alphanumerics plus ``!#$%&'*+-.^_`|~``), so it validates.

### 4. One token, two renderings

The token is `credsd/<version>+<scope>`. On SDK paths the SDK composes it from the name and
version fields into `lib/credsd/<version>+<scope>`. On the Roles Anywhere path it is the entire
`User-Agent` value, which is already the well-formed `product/version` shape an HTTP user agent
takes.

So one source of truth produces both: the `OnceLock` holds the `FrameworkMetadata`, and `token()`
formats `name/version` back out of it. Deriving the bare token from the stored metadata — rather
than storing two values, or formatting the string twice — is what makes Requirement 2.4's
single-token property structural instead of a convention two call sites have to keep.

The version is optional in `FrameworkMetadata`, so a metadata value carrying none yields no
token at all rather than a bare `credsd/`. Requirement 8.2 forbids a partial marker, and a name
with no version is one.

### 5. Write-once, and absent outside the daemon

`OnceLock` gives Requirement 2.6 for free: set once, never replaced. `cmd_serve` sets it before
the hardening step and before any key or credential enters memory, which satisfies 1.5 — the
first outbound call of the process is already marked.

The accessors return `Option`, and the `None` case is the ordinary one rather than an error:
`creds` never installs the marker, and neither does a unit test unless it means to assert the
header. Because `None` means "send nothing", no call site needs a fallback and no test needs to
clear global state it did not set.

A test that does install the marker installs it for every other test in the same binary, so
tests in one binary must agree on the scope they install and none may assert the uninitialised
state. Every `#[cfg(test)]` module in `credsd-core` compiles into one binary and the
marked-client tests install the marker there, so the unmarked-process check of Requirement 8.2
lives in its own integration-test binary under `crates/credsd-core/tests/`, which never calls
`init`. It asserts on the wire — the user agent a mock endpoint receives carries no `lib/credsd`
segment — rather than on the accessor, which is what keeps `framework_metadata()` and `token()`
`pub(crate)`: an external test binary cannot call them, and widening a crate's API so a test can
read a global is the wrong trade.

The marker being process-global has two further consequences for how the module is written. The
string the scope selects cannot be observed at both values through the `OnceLock`, so the
formatting is a pure function the lock calls rather than logic inside `init`. And installing it is
always an explicit call to `init`, never a side effect of asking for something else: process-wide
state that one caller sets changes what every later caller sees, so where it is set has to be
visible at the call site rather than buried in an accessor.

### 6. The Roles Anywhere header is outside the signature

`User-Agent` is excluded from the SigV4 canonical headers unconditionally — the vendored
canonicalizer filters it alongside `authorization` and `x-amzn-trace-id`, because it can change
between retries and is not security-relevant. So the header is sent but never signed, and
Requirement 4.2 holds no matter where in the signing sequence it is attached.

The field is `Option<String>` and defaults to `None`, so the vendored helper sends no
`User-Agent` at all when no caller asks to be identified (Requirement 4.4) — which is also
upstream's behavior, keeping the delta to one additive field.

### 7. The marked surface is credsd's AWS service API calls

Two paths are outside it and stay unmarked.

**Third-party identity provider endpoints**, reached through the shared `reqwest` client. Every
caller of that client is an operator-configured OAuth or OIDC endpoint. A marker there reaches
no AWS-side request record — the goal of the whole spec — while telling a third party credsd's
version and install scope. The cost-benefit is strictly negative, so the client is left alone.

**The AWS Sign-In token endpoint.** AWS operates it, but it is an OAuth token endpoint rather
than an AWS service API: credsd signs nothing and uses no SDK client to reach it, so there is no
framework-metadata slot to fill and the whole `User-Agent` is credsd's to choose. What it
chooses is `aws-cli/2.15.0`, which means credsd's Sign-In traffic is recorded as AWS CLI
traffic. That is a real cost, named in Requirement 7.2 and in the Non-goals rather than papered
over: for the `aws-login` source, attribution rests on the `sts:GetCallerIdentity` call and not
on the token calls. Whether the value has to stay is the open question below.

### 8. The version comes from the daemon crate

Requirement 2.2 is about the version of the `credsd` binary, so `init` takes the version as an
argument and `cmd_serve` passes `env!("CARGO_PKG_VERSION")`, which expands in `credsd-daemon`.

Formatting the version inside `credsd-core` instead would read `credsd-core`'s own package
version. The four crates are pinned separately rather than inheriting one workspace version, so
that reading is right only while all four are bumped together — an invariant nothing enforces
and nothing would report breaking. One argument moves the version to the crate the requirement
names and makes 2.2 structural.

## Open question

### Sign-In's user-agent sensitivity

Decision 7 leaves the Sign-In token endpoint on `aws-cli/2.15.0`. The reason on record is the
`aws_login` module's own note that the client id and user agent are the AWS CLI's and that
"Sign-In may refuse them from another client" — an assumption, not a measurement. Whether the
value can be replaced with the marker is answered by sending an otherwise identical token
request with a `User-Agent` of `credsd/<version>+<scope>` and recording whether it is accepted.

If it is accepted, Requirement 7.2 is a gap to close rather than a constraint to keep. If it is
refused, 7.2 has evidence behind it. Until then the endpoint keeps the value, because an
unverified assumption is a reason to leave a working sign-in alone.

## Implementation

`crates/credsd-core/src/user_agent.rs`:

```rust
static MARKER: OnceLock<FrameworkMetadata> = OnceLock::new();

fn marker_version(version: &str, system: bool) -> String {
    format!("{version}+{}", if system { "system" } else { "user" })
}

pub fn init(version: &str, system: bool) {
    match FrameworkMetadata::new("credsd", Some(marker_version(version, system))) {
        Ok(md) => { let _ = MARKER.set(md); }
        Err(e) => tracing::warn!(error = %e, "attribution marker rejected; calls go unmarked"),
    }
}

pub(crate) fn framework_metadata() -> Option<FrameworkMetadata> {
    MARKER.get().cloned()
}

pub(crate) fn token() -> Option<String> {
    MARKER
        .get()
        .and_then(|md| md.version().map(|v| format!("{}/{}", md.name(), v)))
}
```

`marker_version` is separate from `init` for the reason in Decision 5: it is the only part a
test can exercise at both scopes, since the `OnceLock` holds one.

`FrameworkMetadata` is re-exported from `aws_sdk_sts::config`, so no new dependency is needed.

`cmd_serve` installs it with its own crate's version:

```rust
credsd_core::user_agent::init(env!("CARGO_PKG_VERSION"), system);
```

Each SDK call site pushes onto the builder it already has:

```rust
if let Some(md) = crate::user_agent::framework_metadata() {
    conf.push_framework_metadata(md);
}
```

`push_framework_metadata` takes a value on `&mut Builder`, so there is no `Option`-taking setter
to mirror `set_app_name`'s one-liner. The three lines are repeated at the six call sites rather
than wrapped: the builder types are distinct per SDK crate, so a shared helper would need a
trait or a macro to bridge `aws_sdk_sts::config::Builder`,
`aws_sdk_sso::config::Builder`, and `aws_sdk_ssooidc::config::Builder` — more machinery than the
repetition costs.

The Roles Anywhere provider fills the vendored input's field:

```rust
user_agent: crate::user_agent::token(),
```

## File changes

| File | Role |
|---|---|
| `crates/credsd-core/src/user_agent.rs` | Owns the marker: validation, the write-once `OnceLock`, and the two accessors |
| `crates/credsd-core/src/lib.rs` | Declares the module |
| `crates/credsd-core/tests/` | Holds the Requirement 8.2 check, in a binary that never calls `init` |
| `crates/credsd-daemon/src/main.rs` | `cmd_serve` installs the marker before hardening, passing this crate's `CARGO_PKG_VERSION` and the install scope |
| `crates/credsd-core/src/providers/iam_user.rs` | `sts:GetSessionToken` client carries the marker |
| `crates/credsd-core/src/providers/oauth/mod.rs` | `sts:AssumeRoleWithWebIdentity` client carries the marker; the shared IdP HTTP client does not |
| `crates/credsd-core/src/providers/aws_login.rs` | `sts:GetCallerIdentity` client carries the marker; the Sign-In token endpoint keeps `aws-cli/2.15.0` |
| `crates/credsd-core/src/providers/scope.rs` | `sts:GetScopedCredentials` client carries the marker |
| `crates/credsd-core/src/providers/sso.rs` | SSO and SSO OIDC clients carry the marker on every call |
| `crates/credsd-core/src/providers/roles_anywhere.rs` | Passes the bare token into `SignRequestInput` |
| `vendor/rolesanywhere/crates/core/src/pipeline.rs` | `SignRequestInput.user_agent`, sent as a header outside the signature |
| `vendor/rolesanywhere/README.md` | Records the field as a local delta and what a swap for the published crate would drop |

## Rejected alternatives

**`AppName` / the `app/` segment.** The slot names the application a call is for, which is the
consumer's, not credsd's; `StoreReplace` makes the last writer win. Decision 1.

**An operating-system component in the token.** Duplicates the SDK's own `os/` on every SDK
path, and keeping it only on the Roles Anywhere path would mean two different tokens.
Decision 2.

**Install scope in the name field (`credsd-user`).** Splits credsd's calls across two names, so
no single name matches them all. Decision 3.

**Storing the bare token and the metadata separately.** Two sources of truth for one token;
Requirement 2.4 would hold only by convention. Decision 4.

**A configurable marker, or an opt-out.** A marker an operator can set makes attribution
meaningless, since a call marked as credsd would prove nothing. An opt-out has nothing to
decline: the disclosure is a released version and an install scope, to the endpoint already
receiving the call. Requirement 6.

**Marking the shared IdP HTTP client.** Reaches no AWS-side request record while disclosing
version and install scope to an operator-configured third party. Decision 7.

**Replacing the AWS Sign-In user agent.** Deferred, not rejected: whether Sign-In's acceptance
depends on the value it receives is unverified, and an unverified assumption is not a reason to
change a working sign-in. Decision 7 and the Open question.

**Formatting the version inside `credsd-core`.** Reads `credsd-core`'s package version where
Requirement 2.2 names the daemon binary's, which agrees only while all four separately pinned
crate versions are bumped together. Decision 8.

**A generic helper or macro over the per-crate config builders.** The builder types differ per
SDK crate, so bridging them costs a trait or a macro to save three lines at six call sites.
Implementation note.
