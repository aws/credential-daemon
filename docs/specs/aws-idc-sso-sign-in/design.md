---
status: draft
created: 2026-11-25
---

# Design: aws-idc-sso sign-in

## Decision 1: authorization code is the default

The Auth_Code_Flow binds a sign-in to the machine that started it in two ways. The redirect
reaches only a listener on that machine's loopback, and the code is worthless without the PKCE
verifier, which never leaves the daemon. The Device_Code_Flow has neither. A user who approves a
code approves whoever is polling for it, so an attacker who starts a device authorization against
the victim's instance and sends them the link receives the victim's session. That session reaches
every account and role the victim holds until it ends.

A default sets the habit. If every legitimate sign-in shows a device-code page, approving a code
someone else sent you looks routine, and that is exactly what a phishing attempt needs. With the
Auth_Code_Flow as the default, a device-code page shows up only when the user asked for one
(`remote`).

Identity Center's guidance for native applications sets the same rule. `authorization_code` is the
recommended mode. `device_code` is an opt-in that a tool should not default users to without a
product need reviewed with Identity Center.

## Decision 2: no automatic fallback

Requirement 1.6 rules out switching flows on failure. A daemon that fell back to device code
whenever the authorization-code Registration was refused would be a silent downgrade, and anything
able to make that Registration fail — a misconfigured instance, a proxy, an endpoint override —
could choose the flow that can be phished. The error in 1.7 names the remedy instead, so the user
makes the choice.

The legacy Registration retry in 3.1 is not a fallback in this sense. It retries the same flow
with a Registration shape that older instances accept, and it never changes which flow runs.

## Decision 3: the flow is how the sign-in runs, not what it signs in to

`remote` and `callback_port` decide how this machine reaches Identity Center, not which instance,
account, or role the credential serves. This mirrors `aws-login-identity` Decision 4 for
`aws-login`. `credential-retrieval-api` Requirement 17 AC 11 already lists exactly the settings it
compares, and neither of these is among them. Requirement 1.8 makes that explicit. The mechanism
keeps the existing property that no new setting escapes the gate by accident: the gate compares
`SsoConfig::is_reauth_of`, which destructures `SsoConfig` naming every field, with
`remote: _` and `callback_port: _` as the two exemptions. A field added to `SsoConfig` does not
compile there until someone places it on one side of the gate, so a field is exempt only by a
visible choice. `describe_sso_change` destructures the same way, so a gated field also gets a
clause in the challenge.

Leaving the gate off a flow change gives an attacker nothing new. A same-uid process that
re-bootstraps with `remote: true` gets a device code it could have requested straight from Identity
Center without credsd. The sign-in it starts still has to be approved by a person, and it lands in
the caller's own credential, under the same instance, pair, and allowed list.

Requirement 1.3 makes the flow a per-request choice rather than a sticky one, unlike the other
settings AC 11 keeps when a request omits them. Keeping a stored `remote: true` would mean a
credential bootstrapped once over SSH stays on device code for good, even after the user is back at
a desktop. A bootstrap that does not ask for device code returns to the default. `callback_port`
follows the same rule for the same reason: a bootstrap that names no port gets an ephemeral one.
It also means the stored settings never hold `remote = true` beside a port, a combination 1.4
refuses on a request.

## Migration

Every `aws-idc-sso` credential stored before the Flow_Setting existed has none, and was signed in
with device code. Under 1.5 it runs the Auth_Code_Flow at its next Interactive_Sign_In. Unattended
refresh is untouched (5.2), so nothing changes until the Identity Center session ends and
`creds login` or a bootstrap needs the browser. That is intended: carrying device code forward for
old credentials would keep the flow that can be phished on exactly the population that never chose
it.

A credential that lives on a host with no local browser therefore needs one re-bootstrap with
`--remote`, which 1.8 treats as an ungated re-authentication. A user who misses the release note
learns it from the sign-in itself: the URL leads nowhere, the wait times out, and the timeout names
`--remote` (7.5).

Nothing on disk is rewritten. A `credentials.toml` entry with no `remote` or `callback_port` reads
as their defaults. An `sso_token.enc` sealed without a Registration expiry reads as expiry unknown
(5.4): the new field is optional and defaults when absent, and a sealed expiry of zero or less is
stored as absent, and only Identity Center's refusal ends
that sign-in's refresh.

## Decision 4: a fresh Registration per sign-in, with its expiry sealed

Each Interactive_Sign_In registers a new public client, and the token is sealed together with that
Registration. Refresh keeps using the sealed Registration, so a sign-in that stays alive never
registers again.

The Registration's expiry is not a security control. The client is public, anyone can register
one, and the secret only proves that someone called `RegisterClient`. What it does do is cap how
long a refresh can keep the sign-in alive: once the Registration expires, Identity Center refuses
the refresh. So the daemon seals `clientSecretExpiresAt` and treats a passed expiry, or an
`InvalidClientException`, as "re-authentication required" (5.3). Without that, an expired
Registration would read as a transient refresh failure. The background loop would keep retrying,
and the user would never be told to log in.

Caching the Registration across sign-ins, as the AWS CLI does, would save one call per
Interactive_Sign_In and add a sealed file and its expiry handling. For this daemon that is not
worth it (Non-Goals).

## Decision 5: the daemon owns the listener

The loopback listener, the `state`, and the PKCE verifier all live in the daemon, as they do for
`aws-login` and `aws-web-identity`. The client sees only the authorization URL, which carries the
public challenge and the `state`. A client — `creds`, or the AWS CLI — never holds anything that
could redeem a code, and the token goes straight from Identity Center into the sealed file. The
`state` is still not public: it is what gets a code accepted by the listener, and the daemon
redeems whatever code it accepts with its own verifier. So the URL is never logged, and never
handed to another process in its argv (Decision 6).

This assumes the daemon and the browser share a loopback interface. That holds for a user-scoped
daemon and for a system daemon on the same host. A host that cannot provide it — the daemon in a
container or a separate network namespace from the browser — uses the Device_Code_Flow.

The page the listener serves on the redirect may assert only what is true at the instant it is
written: that the sign-in was received. It is sent before the token exchange, and for this flow
before the account and role are chosen and `GetRoleCredentials` is called, so anything it says
about a usable credential is a promise the daemon cannot yet keep.

## Decision 6: `creds` prints the authorization URL

Requirement 7.1 applies the rule `aws-login` already follows. A browser launcher gets the URL in
its argv, which other local users can read. With the `state` in hand, another user can open the same
URL in their own browser, sign in as themselves, and race their code to the daemon's listener. The
verifier matches, because the code was issued against the daemon's own challenge, so the victim's
credential ends up holding the attacker's sign-in. Printing the URL costs one click and closes that
path.

The device-code verification URL carries no secret, and the bare form the daemon sends (3.2) does
not even carry the user code, so `creds` may still open it.

## Wire

- `ProviderParamsSso` gains `remote: bool` (`#[serde(default)]`) and `callback_port: Option<u16>`,
  with the same field shapes as `ProviderParamsAwsLogin`. Unlike `aws-login`, whose daemon path
  leaves the `remote`/`callback_port` conflict to `creds`, the SSO handler rejects the pair itself
  (1.4), and an out-of-range port fails as `-32602` (1.2). A client that sends neither gets the
  Auth_Code_Flow, which is the point: the AWS CLI's existing requests change flow with no change on
  its side.
- Neither flow adds a progress type. The Auth_Code_Flow sends the existing `authorize_url`
  notification, and the Device_Code_Flow keeps sending `device_code`. Any client that handles an
  `aws-login` bootstrap already handles both. The two types that are added, `enter_account_id` and
  `enter_role_name`, belong to a failed listing (4.4) rather than to either flow, and each carries
  the reason the listing failed; the role step also carries the account the role will be in.
- To keep its own flags meaningful, the AWS CLI maps `--use-device-code` to `remote: true` and
  `--redirect-port` to `callback_port`. That mapping is on the CLI's side; the daemon does not
  depend on it.

## Flow

```
client                       daemon                               Identity Center
  │ credential/bootstrap ───▶ │                                         │
  │                           │ RegisterClient (authorization_code) ──▶ │
  │                           │ bind 127.0.0.1:<port>                   │
  │ ◀── authorize_url ─────── │                                         │
  │ (user opens the URL)      │                                         │
  │                    browser ─── sign in, Allow ──────────────────────▶│
  │                           │ ◀─ 302 127.0.0.1:<port>/oauth/callback ─┤
  │                           │ CreateToken (code + verifier) ────────▶ │
  │                           │ seal sso_token.enc (staged)             │
  │ ◀── select_account/role ─ │ (only when no pair is named or stored)  │
  │ ◀── enter_account_id ──── │ (only when the listing fails: 4.4)      │
  │ ◀── enter_role_name ───── │                                         │
  │                           │ commit: staged sign-in replaces stored  │
  │ ◀── result ────────────── │                                         │
```

## File changes

| File | Change |
|---|---|
| `crates/credsd-core/src/providers/sso.rs` | Auth_Code_Flow begin/finish beside the device flow; `CachedSsoToken` gains an optional Registration expiry (`#[serde(default)]`, so a 0.2.0 file reads as expiry unknown); `InvalidClientException` and an expired Registration read as reauth in unattended refresh, not in logout's refresh, and so does `UnauthorizedException` from any renewal call made with the access token — `GetRoleCredentials`, `ListAccounts`, `ListAccountRoles` — but not from logout's `Logout`, which reads as a rejected token (`credential-retrieval-api` Requirement 15 AC 18, 6.1); the legacy Registration retry narrows to a refused Registration (3.1) |
| `crates/credsd-core/src/config/mod.rs` | `SsoConfig` gains `remote` and `callback_port`; `SsoConfig::is_reauth_of` is the gate's comparison, an exhaustive destructure that exempts those two by name (Decision 3) |
| `crates/credsd-core/src/rpc/methods.rs` | `ProviderParamsSso` gains `remote` and `callback_port`; `ProgressParams` gains `EnterAccountId` and `EnterRoleName`, each carrying the listing's failure as one of the two reason values, and Identity Center's text beside it where the failed listing gave one; `EnterRoleName` also carries the `account_id` the role will be in, which every path to the step has (4.4) |
| `crates/credsd-daemon/src/server/bootstrap.rs` | `bootstrap_sso` and `login_sso` pick the flow from the Flow_Setting; reject `remote` together with `callback_port`, on a request (1.4) and in a stored entry (1.3); `same_provider_source` calls `is_reauth_of`; sign-in errors map to `PROVIDER_REFUSED`/`AUTH_TIMEOUT` with `data.reason` `auth_code_refused`/`redirect_timeout` (1.7, 2.6) instead of `INTERNAL`, and every other sign-in failure to the code its class carries (`credential-retrieval-api` Requirement 8 AC 9); `login_sso` returns a transient renew error instead of falling through to an Interactive_Sign_In (5.5); in `bootstrap_sso`, a `ListAccounts` or `ListAccountRoles` that cannot list asks for whatever it left unresolved through the two `enter_*` steps instead of failing the sign-in, unless the call was refused as `UnauthorizedException`, which fails the sign-in as `REAUTH_REQUIRED` and asks for neither value (4.4, 5.3); a malformed answer fails as `VALIDATION_ERROR` with `data.reason` `malformed_step_answer` (4.4) — `login_sso` resolves from the stored pair and reaches neither step |
| `crates/credsd-client/src/lib.rs` | The bootstrap handler trait gains one method per `enter_*` step, beside `select_account` and `select_role`, each taking the step's reason, and `enter_role_name` the account the role will be in |
| `crates/credsd-core/src/rpc/mod.rs`, `crates/credsd-core/src/rpc/uds.rs`, `crates/credsd-core/src/error.rs` | `RpcError::with_reason`; the two sign-in reason constants `auth_code_refused` and `redirect_timeout`, the two step reason values `listing_refused` and `listing_unavailable`, and `malformed_step_answer`, which rides `VALIDATION_ERROR` and so maps as that code does rather than through the `DaemonError::SignInFailed` allowlist; a `PROVIDER_REFUSED` or `AUTH_TIMEOUT` carrying one of the two sign-in reasons maps to `SignInFailed`, so the reason survives to `creds` |
| `crates/credsd/src/main.rs` | `--remote` and `--callback-port` on `bootstrap aws-idc-sso`; the `--remote` hint keyed on `data.reason` (7.4, 7.5); the two `enter_*` steps prompt for a value and show the step's reason (7.6); `--no-browser` on `login` and `bootstrap`, carried into the handler that renders a `device_code` notification, where it withholds the launch (7.2) |
| `docs/api/openrpc.json`, `docs/reference/api.md`, `docs/reference/commands.md`, `docs/reference/configuration.md` | The new params, flags, and stored keys; the five `data.reason` values; the flow description; the contract carries the two `enter_*` progress notifications with their reason field, and the `credential/bootstrap` result is described as one schema whose fields are independently optional rather than as exclusive variants, so an `aws-idc-sso` sign-in's reported pair has a home beside `boundary` (4.2, `credential-retrieval-api` Requirement 17 AC 12) |

The PKCE generator, the `state` token, `PendingLogin`, and `CallbackServer` in `providers/oauth/`
are reused. That module also holds `callback::TIMED_OUT`, the wait's timeout detail as a constant
so the SSO flow can tell a redirect timeout from every other failure, and the vendored
`login.html` from which the success and failure bodies the listener serves are derived.

## Platform one-way doors

- **The listener lives in the daemon.** Decision 5 commits every platform to a daemon that can
  bind the loopback the user's browser reaches. A future platform that runs the daemon somewhere
  else (a separate VM, a hardened service with no loopback) gets only the Device_Code_Flow unless
  the client is allowed to relay the redirect. A relay would have to carry the code without the
  verifier, which keeps the verifier's property but adds a new path for a client to inject codes.
  That is a design to do when such a platform comes up, not a shape to lock in now.

## Open questions

- **The AWS CLI and the browser launcher.** The CLI opens the URL it receives, which exposes the
  `state` as in Decision 6. Whether the integration prints the URL instead is the CLI team's call.
  It belongs in the integration's security review, not in this spec.
- **Identity Center and port-less loopback redirects.** 2.1 assumes Identity Center matches a
  loopback redirect registered without a port against any port, as RFC 8252 section 7.3 asks of
  an authorization server. Confirm against the service before implementing; if it does not,
  `callback_port` becomes required for the Auth_Code_Flow and the Registration names the port.
- **The Registration's expiry, when it is unknown.** When `clientSecretExpiresAt` is absent, or
  the token was sealed before the field existed, the expiry is unknown and only Identity Center's
  refusal (5.3) ends refresh (5.4). Which error Identity Center returns for an expired
  Registration — `InvalidClientException` is assumed — should be confirmed against the service.
