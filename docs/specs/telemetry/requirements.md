---
status: draft
created: 2026-12-04
---

# Requirements: Telemetry

## Summary

credsd makes AWS API calls of its own: it refreshes SSO tokens, exchanges web identities,
calls `GetSessionToken`, narrows sessions, and creates Roles Anywhere sessions. Those calls
are made with the AWS SDK for Rust, so without further identification they are
indistinguishable in AWS-side request records from calls made by any other application built
on the same SDK, including the applications credsd serves credentials to.

credsd stamps a fixed **usage-attribution marker** on the outbound AWS calls it makes on its
own behalf, so that those calls are attributable to credsd, to a released version of it, and
to the install scope it is running in. The marker rides the user agent of calls credsd was
already going to make. Nothing else is collected, nothing is reported anywhere, and the marker
carries no information about the user, the host, or the credential.

## Goals

- An AWS service API call credsd makes on its own behalf is distinguishable in AWS-side
  request records from a call made by an application credsd served.
- A marked call is attributable to a released version of credsd and to its install scope.
- Telemetry costs no request, no endpoint, no stored state, and no configuration surface.

## Non-goals

- Counting, sampling, aggregating, or reporting anything locally. credsd keeps no telemetry
  state and emits no telemetry record of its own.
- Identifying an installation, a host, a user, or a credential. The marker is the same bytes
  on every host running the same build in the same scope.
- Attributing credsd's AWS Sign-In token calls. Those carry the fixed `aws-cli/2.15.0` user
  agent the Sign-In flow is built around, so they are recorded as AWS CLI calls and are not
  distinguishable as credsd's at all. This is a known gap against the first Goal, held open by
  Requirement 7.2.
- Marking anything that is not an AWS service API call (Requirement 7).
- Reporting the host operating system on the Roles Anywhere path (Requirement 2.5).

## Terminology

- **Marker** — the usage-attribution token credsd carries on its own outbound AWS calls.
- **Install scope** — whether the daemon is running as the system service (`system`) or not
  (`user`). Requirement 2.3 defines it.
- **SDK path** — an outbound AWS call made through a generated AWS SDK client.
- **Roles Anywhere path** — the `rolesanywhere:CreateSession` call, which credsd signs and
  sends itself rather than through a generated SDK client.

## Requirements

### Requirement 1: credsd's own AWS service API calls are attributable, and cost nothing extra

**User story:** As an operator, I want credsd's own AWS traffic to be identifiable as
credsd's, so that I can tell its calls apart from the calls of the applications it serves
without credsd sending anything anywhere.

#### Acceptance Criteria

1.1. Every outbound AWS service API call the daemon makes on its own behalf SHALL carry the
     marker in the user agent it sends. On SDK paths that is every user-agent header the SDK
     emits, `User-Agent` and `x-amz-user-agent` alike, because the SDK renders the marker into
     both; on the Roles Anywhere path it is the `User-Agent` header alone.

1.2. The marker SHALL ride only requests credsd makes for another purpose. credsd SHALL NOT
     make any network request whose purpose is telemetry, and SHALL NOT add a request, a
     round trip, or a retry to any call in order to carry the marker.

1.3. There SHALL be no telemetry reporting endpoint, destination, queue, file, counter, or
     metric. The AWS-side record of the call that carried the marker is the whole of what
     credsd's telemetry produces; credsd neither reads nor retains that record.

1.4. Carrying the marker SHALL NOT change a call's operation, parameters, endpoint, signature,
     retry behavior, or result. A marked call and an unmarked one differ only in the user-agent
     headers they send.

1.5. The marker SHALL be present on the first outbound call of a daemon process, not
     installed lazily on a later one.

### Requirement 2: the marker is one token with a fixed shape

**User story:** As someone reading AWS-side request records, I want credsd's marker to be one
predictable token, so that a single pattern finds credsd's calls on every path.

#### Acceptance Criteria

2.1. The marker SHALL be the token `credsd/<version>+<scope>`, where `<version>` is the
     released version of the daemon build and `<scope>` is `system` or `user`.

2.2. `<version>` SHALL be fixed at compile time from the package version of the build, and
     SHALL be the version of the `credsd` daemon binary that is running.

2.3. `<scope>` SHALL be `system` when the daemon is running as the system service and `user`
     otherwise, so `user` covers both a user-scoped service and a daemon run ad hoc from a
     shell; on Linux it covers only the latter, since `credsd install --user` refuses there. What
     establishes it is per platform. On Unix it is the `--system` argument to `serve`, which
     `credsd install` bakes into the service definition it writes on the system path; the daemon
     enforces that argument against the service account's uid where that account exists, and
     takes it at its word on a host where it does not. On Windows it is the service mode of
     `windows-service-installation` Requirement 2, which an argument selects but the service
     controller's dispatcher connection and the service-SID check establish, so the argument
     alone does not.
     Scope SHALL be carried as semver build metadata — the `+<scope>` suffix on the version — so
     that the version compares as the plain version it is.

2.4. The marker SHALL be one token across every path. The SDK path and the Roles Anywhere path
     SHALL differ only in how the token is rendered into the headers (Requirements 3.1 and
     4.1), never in the token's own bytes.

2.5. The token SHALL NOT report the host operating system. On SDK paths the SDK already sends
     the operating system in its own `os/` segment, so a component in the token would
     duplicate it; on the Roles Anywhere path the operating system is therefore not reported
     at all, which is accepted in exchange for the single-token property of 2.4.

2.6. The marker SHALL be fixed for the lifetime of a daemon process: installed once and not
     replaceable, reassignable, or removable afterwards.

2.7. The marker's length SHALL be bounded by the version and the scope word alone. No input,
     configuration value, credential, or request field SHALL be able to lengthen it.

### Requirement 3: on SDK paths the marker is framework metadata, not an app name

**User story:** As a user whose applications receive credentials from credsd, I want the
user-agent slot that identifies *my* application to stay mine, so that credsd identifying
itself never displaces or shadows my application's own identification.

#### Acceptance Criteria

3.1. An AWS SDK client the daemon builds SHALL carry the marker as the SDK's framework
     metadata, with name `credsd` and version `<version>+<scope>`, which the SDK renders as
     the `lib/credsd/<version>+<scope>` segment of the user agent it sends.

3.2. The daemon SHALL NOT set the SDK app name on any client it builds, so the `app/` segment
     is absent from credsd's own calls. That segment names the application an AWS call is
     being made *for*, and credsd's configuration vocabulary treats it as a consumer-side
     setting: `sdk.sdk_ua_app_id` is a value an operator sets for the consumer and credsd
     hands over, as `AWS_SDK_UA_APP_ID` or as the `sdk_ua_app_id` AWS config key, never a
     value credsd fills in for itself. A tool whose job is handing credentials to other
     people's applications does not occupy that slot. `lib/` is the segment for a tool built
     on the SDK, and that is what credsd is on its own calls.

3.3. The marker SHALL be additive. It SHALL NOT remove or overwrite any other identification
     the SDK, the runtime, or a later layer places in the user agent, and a later layer adding
     its own framework metadata SHALL NOT remove credsd's.

3.4. Every SDK client the daemon builds for an AWS service endpoint SHALL carry the marker.
     This covers, at minimum, the clients that call `sts:GetSessionToken`,
     `sts:AssumeRoleWithWebIdentity`, `sts:GetCallerIdentity` and `sts:GetScopedCredentials`,
     and the SSO and SSO OIDC clients on all of their calls. A new SDK client added later is
     subject to this criterion.

### Requirement 4: the Roles Anywhere path carries the same token without an SDK client

**User story:** As someone reading AWS-side request records, I want a Roles Anywhere session
credsd created to be attributable to credsd the same way an STS call is, even though credsd
signs that request itself.

#### Acceptance Criteria

4.1. The `rolesanywhere:CreateSession` request SHALL carry the marker as the whole value of
     its `User-Agent` header — the bare token of Requirement 2.1, with no `lib/` prefix and no
     other segment.

4.2. The `User-Agent` header SHALL NOT appear in the signature's signed-headers list.

4.3. Carrying the header SHALL NOT change the request's canonical form, its signature, or
     whether the request is accepted. A request that would succeed unmarked SHALL succeed
     marked.

4.4. The signing helper SHALL send no `User-Agent` when none is supplied, so a caller that
     does not ask to be identified is not identified.

### Requirement 5: the marker carries nothing about the user, the host, or the credential

**User story:** As a user, I want to know exactly what leaves my machine, so that I can see
that credsd identifying itself tells AWS nothing about me.

#### Acceptance Criteria

5.1. The marker SHALL NOT contain, or be derived from, any of: a secret, key, token, or any
     credential material; a credential name, tag, or source; a role, profile, trust anchor,
     account identifier, or ARN; a uid, username, group, or home directory; a hostname, host
     identifier, MAC address, or IP address; a filesystem path; a timestamp; a serial number,
     session identifier, or request-correlating value of any kind.

5.2. The marker SHALL be derived only from the compile-time version and the install scope. Two
     hosts running the same build in the same scope SHALL send byte-identical markers, so the
     marker cannot distinguish one installation, host, or user from another.

5.3. The marker SHALL NOT be a unique, random, persisted, or per-install identifier, and
     credsd SHALL NOT persist any value used to construct it.

### Requirement 6: the marker is not configurable

**User story:** As an operator, I want the marker to mean the same thing everywhere, so that a
call marked as credsd really was credsd.

#### Acceptance Criteria

6.1. No configuration key, environment variable, command-line flag, socket method, or file
     SHALL set, alter, extend, or suppress the marker. A marker an operator could choose would
     make attribution meaningless: a call marked as credsd would prove nothing, and a call
     credsd made could be marked as something else.

6.2. The marker SHALL have no opt-out. It discloses only a released version and an install
     scope, to the AWS endpoint that is already receiving and recording the call, on a call the
     daemon was already making. There is no disclosure for an operator to decline.

6.3. The install scope that selects `<scope>` SHALL be the scope the daemon is already running
     under, not a separately configurable value.

### Requirement 7: only credsd's AWS service API calls are marked

**User story:** As a user whose credentials come from a third-party identity provider, I want
credsd not to announce its version and install scope to that provider, since doing so would
tell the provider about my machine without making any AWS call attributable. As someone reading
AWS-side request records, I want to know which of credsd's own calls the marker does not reach,
so that an unmarked call is a documented case and not a bug.

#### Acceptance Criteria

7.1. A request to a third-party identity provider endpoint — an OAuth or OIDC authorization,
     token, or device endpoint reached over credsd's shared HTTP client — SHALL NOT carry the
     marker. Such an endpoint is operator-configured and outside AWS: the marker would reach
     no AWS-side request record while disclosing credsd's version and install scope to a third
     party.

7.2. The AWS Sign-In token endpoint SHALL NOT carry the marker. It is operated by AWS, but it
     is an OAuth token endpoint rather than an AWS service API, and it sends the fixed user
     agent `aws-cli/2.15.0` that the Sign-In flow is built around. credsd's Sign-In calls are
     therefore recorded as AWS CLI calls and are not attributable to credsd — the one place the
     first Goal does not hold.

7.3. A process other than a serving daemon SHALL NOT install the marker. The `creds` client
     reaches AWS only through the daemon socket, so its own requests are unmarked.

### Requirement 8: an unavailable marker never costs a credential

**User story:** As a user, I want a credential fetch to succeed whether or not credsd managed
to identify itself, so that telemetry can never be the reason I cannot get credentials.

#### Acceptance Criteria

8.1. The marker SHALL be validated once, when it is installed. If it is rejected, the daemon
     SHALL record a warning and leave the marker uninstalled, and SHALL NOT fail to start, fail
     a credential fetch, or retry. Both of the marker's inputs are fixed at build time, so a
     rejection means the build's own version string is not a valid one — not a runtime
     condition an operator can produce. The criterion fixes what happens to that build rather
     than describing a failure mode a released one has.

8.2. A process with no marker installed SHALL make outbound calls that are unmarked and
     otherwise identical. No call site SHALL substitute a fallback, partial, or placeholder
     marker.

8.3. The absence of the marker SHALL NOT appear in any error, result, or user-visible output.
     An operator learns of it from the warning of 8.1 alone.

## Platform considerations

The marker's only platform-dependent input is the install scope, which is a boolean every
service manager can answer. Requirement 2.3 states it as that property first — running as the
system service or not — and names the per-platform source second, so a platform credsd does not
yet support needs only a source named, not a change to what the marker reports.

Requirement 2.5 deliberately drops the operating system from the token. Reversing that is a
two-way door: it changes the token's bytes and the tests that assert them, and touches no
contract — the version field already permits the characters a further component would need.

## Relationship to adjacent specs

**`credential-only-addressing`.** The `sdk.*` settings of `docs/reference/configuration.md`,
`sdk.sdk_ua_app_id` among them, are retained configuration that no caller can set or be served
while environment tables are invalid. Requirement 3.2 does not depend on that key being
reachable: it rests on whose slot `app/` is, which holds either way.

**`scoped-credentials`.** Its `sts:GetScopedCredentials` layers are AWS calls credsd makes on
its own behalf, so Requirement 3.4 covers them. The layer description that spec sends is
per-request detail recorded with the call and is not telemetry: it is an input to the
operation, not an identification of the caller.

**`aws-idc-sso-sign-in`.** Its SSO OIDC and SSO calls are covered by Requirement 3.4. Its
third-party identity provider traffic, where the sign-in is not AWS Identity Center, is
covered by Requirement 7.1.

**`aws-login-identity`.** Its AWS Sign-In token endpoint is the Requirement 7.2 case, so an
`aws-login` credential is attributable to credsd on its `sts:GetCallerIdentity` call
(Requirement 3.4) and not on its token calls.

**`presence-gated-operations`.** Its Requirement 7.2 fixes the postures credsd supports, which
bounds the install scopes Requirement 2.3 can report: a per-user LaunchAgent on macOS from the
official release build, and system units only on Linux.
