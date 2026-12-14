---
status: draft
created: 2026-11-25
---

# Requirements: aws-idc-sso sign-in

**Depends on:** `credential-retrieval-api` (Requirement 15 AC 18 for logout, Requirement 17 for
account and role selection and re-authentication), `presence-gated-operations` (Requirement 1.7).

## Introduction

An `aws-idc-sso` credential holds an AWS IAM Identity Center sign-in. The daemon runs the sign-in,
seals the resulting tokens, refreshes them unattended, and brokers role credentials from them. A
client — `creds`, or the AWS CLI over the same JSON-RPC surface — only relays what the daemon asks
it to show.

Identity Center offers two OAuth flows for a native client:

- **Authorization code with PKCE.** The browser signs in and redirects to a loopback port on the
  machine that started the sign-in. A secret verifier that never leaves the daemon must accompany
  the code, so a code is worth nothing to anyone else.
- **Device code.** The daemon gets a short user code and a verification URL. Anyone, on any
  device, who approves that code authorizes whoever is polling. Nothing ties the approval to the
  machine that asked, which is what makes the flow usable for phishing.

Authorization code is the default. Device code is an explicit opt-in for a host whose browser is
somewhere else, such as one reached over SSH. Identity Center's guidance for native applications
asks for exactly this: default to `authorization_code`, and offer `device_code` only as an opt-in.

## Glossary

- **Auth_Code_Flow**: the OAuth 2.0 authorization code grant with PKCE (`S256`), redirected to a
  loopback listener the daemon binds.
- **Device_Code_Flow**: the OAuth 2.0 device authorization grant (RFC 8628).
- **Flow_Setting**: the credential's `remote` setting. `false` or absent selects the
  Auth_Code_Flow; `true` selects the Device_Code_Flow.
- **Registration**: the public OIDC client the daemon registers with Identity Center
  (`RegisterClient`) for one sign-in, and the client id, client secret, and expiry it returns.
- **Refused_Registration**: a `RegisterClient` call Identity Center answers with a service error
  that rejects the request itself — its grant types, redirect URI, scopes, or metadata. A transport
  failure (DNS, TLS, proxy, timeout), throttling, an internal server error, or a response the SDK
  cannot parse is not a Refused_Registration; it fails the sign-in as an ordinary provider error.
- **Interactive_Sign_In**: a sign-in that needs the user at a browser — a bootstrap, or a
  `credential/login` whose unattended refresh has ended.

## Requirement 1: Flow selection

1.1. An Interactive_Sign_In of an `aws-idc-sso` credential SHALL run the Auth_Code_Flow unless the
     Flow_Setting selects the Device_Code_Flow.

1.2. `credential/bootstrap` with an `aws-idc-sso` provider SHALL accept `remote` (boolean, default
     `false`) and `callback_port` (integer, `1024..=65535`, optional). A `callback_port` outside
     that range SHALL fail as invalid params (`-32602`) before any provider flow runs. The system
     SHALL store both with the credential, omitting each when it holds its default, so
     `credential/login` runs the same flow on the same port.

1.3. Each `credential/bootstrap` SHALL take the Flow_Setting and `callback_port` from the request,
     not from the stored credential. A request that omits `remote` selects the Auth_Code_Flow, and
     one that omits `callback_port` stores none and binds an ephemeral port, whatever the
     credential stored before. The default is restored by any bootstrap that does not ask
     otherwise, and the daemon never stores both a Flow_Setting of `true` and a `callback_port`. A
     `credentials.toml` entry edited by hand to hold both SHALL fail `credential/login` as a config
     error naming the two keys, before any flow runs.

1.4. A request naming both `remote: true` and `callback_port` SHALL fail as invalid params
     (`-32602`) before any provider flow runs: the Device_Code_Flow binds no listener. The daemon
     SHALL enforce this itself, not leave it to a client.

1.5. A stored credential with no Flow_Setting SHALL run the Auth_Code_Flow. This includes every
     credential stored before the Flow_Setting existed; see design "Migration".

1.6. The system SHALL NOT change flows on its own. A failure in one flow — a refused
     Registration, a refused authorization, a timeout, a cancellation — SHALL end the sign-in with
     an error and SHALL NOT start the other flow.

1.7. WHEN the Auth_Code_Flow's Registration is a Refused_Registration, THEN the sign-in SHALL fail
     as `PROVIDER_REFUSED` with `data.reason` set to `"auth_code_refused"`, and a message that
     says the instance refused the authorization-code flow, carries Identity Center's reason, and
     says the device-code flow is available by bootstrapping with `remote`. The code is the one
     `credential-retrieval-api` Requirement 8 AC 9 gives a provider's refusal of what was
     presented: the instance rejected the Registration itself, so no retry of the same
     Registration succeeds, and `PROVIDER_UNAVAILABLE` would invite one. Any other failure of the
     Registration SHALL NOT carry that reason.

1.8. `remote` and `callback_port` SHALL NOT take part in deciding whether a bootstrap over an
     existing credential is a re-authentication (`credential-retrieval-api` Requirement 17 AC 11).
     A bootstrap that changes only these two settings is a re-authentication and runs ungated.

## Requirement 2: The authorization-code flow

2.1. The daemon SHALL register a public client for each Auth_Code_Flow sign-in with grant types
     `authorization_code` and `refresh_token`, scope `sso:account:access`, `issuerUrl` set to the
     credential's `start_url`, and the redirect URI `http://127.0.0.1/oauth/callback`. The
     registered URI names no port: Identity Center matches a loopback redirect on any port, as
     RFC 8252 section 7.3 asks of an authorization server, so the port each sign-in binds (2.2) is
     not part of the match. That Identity Center does so is an assumption to confirm against the
     service (design, Open questions).

2.2. The daemon SHALL bind its loopback listener on `127.0.0.1` before it builds the authorization
     URL — on an ephemeral port, or on `callback_port` when one is stored. A port that cannot be
     bound SHALL fail the sign-in with a message naming the port.

2.3. The authorization URL SHALL be `/authorize` on the same OIDC endpoint the daemon's
     `RegisterClient` and `CreateToken` calls resolve to for the credential's `sso_region` and its
     partition, including the test endpoint override when one is set. The SDK has no authorize
     operation, so the daemon takes the scheme and host from that resolved endpoint. No host or
     region SHALL be hardcoded. Its query SHALL carry `response_type=code`, the Registration's
     `client_id`, the bound `redirect_uri` with its port, a `state` of at least 32 random bytes,
     `code_challenge_method=S256`, the `code_challenge`, and `scopes=sso:account:access`.
     The parameter is `scopes`, plural, as Identity Center's `/authorize` names it, not RFC 6749's
     `scope`.

2.4. The daemon SHALL send the authorization URL to the client as an `authorize_url` progress
     notification and SHALL expect no response to it: the result arrives at the daemon's own
     listener. The URL carries no secret a client could redeem a code with: the PKCE verifier
     SHALL NOT leave the daemon and SHALL NOT be logged. The URL's `state` admits a code to the
     listener (2.5), so the URL SHALL NOT be logged and SHALL NOT be passed to another process in
     its argv (7.1).

2.5. The listener SHALL accept only a request whose `state` matches, compared in constant time. A
     request without the matching `state` SHALL be answered and ignored without ending the wait. A
     request with the matching `state` and an `error` SHALL end the sign-in with Identity Center's
     reason. A request with the matching `state` and neither a code nor an `error` SHALL end the
     sign-in with an error.

2.6. The wait for the redirect SHALL be bounded by the same five-minute step bound the
     Device_Code_Flow's wait has. On expiry the sign-in SHALL fail as `AUTH_TIMEOUT` with
     `data.reason` set to `"redirect_timeout"`, and nothing SHALL be stored. No other timeout —
     device-code polling, a selection, a lock — SHALL carry that reason.

2.7. The daemon SHALL exchange the code with `CreateToken`, grant `authorization_code`, sending the
     code, the same `redirect_uri` the authorization URL carried, the PKCE verifier, and the
     Registration's client id and secret. The listener SHALL close once one result has arrived or
     the wait has ended.

## Requirement 3: The device-code flow

3.1. The daemon SHALL register a public client for each Device_Code_Flow sign-in with grant types
     `urn:ietf:params:oauth:grant-type:device_code` and `refresh_token`, scope
     `sso:account:access`, and `issuerUrl` set to the credential's `start_url`. WHEN that
     Registration is a Refused_Registration, THEN the daemon MAY retry once with a Registration that
     names no grant types, scopes, or issuer, for instances that predate them. No other failure —
     of device authorization, of the network — SHALL trigger the retry.

3.2. The daemon SHALL start device authorization and send the verification URL and user code as a
     `device_code` progress notification. The verification URL SHALL be the bare one, without the
     user code embedded, whenever Identity Center returns it.

3.3. The daemon SHALL poll `CreateToken` at the advertised interval, capped at 60 seconds, and every
     5 seconds when the advertised interval is missing, zero, or negative. Polling SHALL stop when
     the code is approved, refused, or expires, or at the five-minute step bound of 2.6, whichever
     comes first.

## Requirement 4: After the token arrives

4.1. Both flows SHALL end in the same state: a sealed token, then account and role resolution, then
     the commit. For a bootstrap the token is sealed into the staged sign-in, not over the stored
     one, and only the commit replaces the stored token, so a cancel at a picker leaves it intact
     (4.3). The flow SHALL NOT change which account or role the credential serves, which
     pairs it may serve, or how a bootstrap over an existing credential is gated.

4.2. Account and role resolution SHALL follow `credential-retrieval-api` Requirement 17: the pair
     the request names, else the stored pair, else a selection the client answers. A
     `credential/login` SHALL NOT ask for a selection. Whichever of those resolves the pair, or a
     value the client supplied under 4.4, a bootstrap's result names it
     (`credential-retrieval-api` Requirement 17 AC 12), so a client that answered no selection
     still learns what the credential serves.

4.3. A sign-in that fails, times out, or is cancelled SHALL leave the stored token and settings
     unchanged.

4.4. WHEN account and role resolution cannot list, because Identity Center refuses the listing or
     cannot be reached, THEN the sign-in SHALL NOT fail. A refusal of the access token itself is
     not that case: WHEN a listing fails because Identity Center refused the token, THEN the
     sign-in SHALL fail as `REAUTH_REQUIRED` and store nothing (4.3), asking for neither value.
     Only a new sign-in recovers a refused token (5.3), so a pair entered against one would be
     committed beside a token no later `credential/get` can serve from, and
     `credential-retrieval-api` Requirement 8 AC 9 gives a refused token that code wherever it
     surfaces. Its remediation SHALL be a new bootstrap, which is the form
     `credential-retrieval-api` Requirement 10 AC 12 prescribes for a credential-addressed
     `REAUTH_REQUIRED` that leaves no stored entry: resolution lists only when neither the request
     nor the stored entry supplies a pair (4.2), so the entry a login would resolve from need not
     exist, and a sign-in that stores nothing does not create it. The daemon SHALL ask the client
     for
     whatever the failed listing left unresolved, as progress steps answered through
     `credential/bootstrap/respond` exactly as the steps of 4.2 are: one notification per step,
     carrying the one value that step asks for. The browser login the user has already completed
     is therefore not discarded over a call that only names choices. A failed account listing
     SHALL ask `enter_account_id` then `enter_role_name`, sent in that order; a failed role
     listing SHALL ask `enter_role_name` alone, since the account is settled — possibly by a
     selection the user has just answered — and that settled account is the one the sign-in is
     stored with. A `credential/login` SHALL reach neither step: it resolves the pair from the
     credential's stored entry, which holds both values, so it never lists. Each step SHALL name
     the reason the listing failed, as one of two values classed as `credential-retrieval-api`
     Requirement 8 AC 9 classes a failure: `listing_refused` WHEN Identity Center refused the
     listing itself, `listing_unavailable` WHEN the call was throttled, unavailable, or timed out,
     or WHEN the daemon cannot place it in either class. Each step SHALL carry Identity Center's
     own text separately where it gave one, so a client keys on the value and never on the text
     (7.5). Every `enter_role_name` SHALL also name the account the role will be in, as
     `account_id`: the settled account, or the one just answered to `enter_account_id`, so a client
     can say which account it is asking about. It is the one account field both paths have — where
     the account listing itself failed there is no name or email to carry — and so it is always
     present. The `enter_role_name` a failed account listing leads to SHALL carry no listing text,
     only the class and that account: no role listing was attempted, so Identity Center gave no
     text about roles, and the account listing's text under a prompt for a role would name a call
     that was never made. The `enter_role_name` of a failed role listing SHALL carry that listing's
     own text as any step does. The two SHALL be their own step types, distinct
     from the account and role selections of 4.2, since a failed listing has no choices to
     present. A client that recognizes neither
     step SHALL answer nothing — the progress type carries a catch-all for a step a client does
     not recognize — and the sign-in SHALL fail once the unanswered step waits out the
     300-second interactive step limit (`drift-detection` Requirement 5.9), which is where a
     failed listing leads anyway.

     The value each step is answered with SHALL satisfy the rules
     `credential-retrieval-api` Requirement 17 AC 2 sets for the same two params, and a sign-in
     SHALL fail when one does not, with no second ask, as `VALIDATION_ERROR` with `data.reason`
     set to `"malformed_step_answer"`: those rules bind request params at deserialize time and a
     step answer is not a request param, so it cannot fail as `-32602`, and a malformed pair
     written to `credentials.toml` breaks every later `credential/get` of the credential. The code
     is the general one for a value that arrives well formed and fails a check, with `data.reason`
     naming the check (`credential-retrieval-api` Requirement 8, `scoped-credentials`
     Requirement 1.2); the answer reaches no provider, so nothing refused it. What the daemon
     SHALL NOT verify is the assignment behind the pair, which it cannot read without the listing
     that just failed: a stored pair Identity Center does not assign is an ordinary state
     (`credential-retrieval-api` Requirement 17, "Who signed in"), so the format is checked and
     the assignment is not. The pair SHALL be stored as the credential's pair and reported like
     any other (4.2). The daemon SHALL audit the failure with its reason, as it audits an
     unresolved signed-in user.

## Requirement 5: Storage and refresh

5.1. The daemon SHALL seal the sign-in to `sso_token.enc` in the credential's data directory: the
     access token, the refresh token when issued, its expiry, the Registration's client id, client
     secret, and expiry, the `start_url`, and the `sso_region`. The access token, refresh token, and
     client secret SHALL zeroize on drop and SHALL NOT be logged.

5.2. Unattended refresh SHALL use the `refresh_token` grant with the sealed Registration. It SHALL
     NOT register a new client and SHALL NOT start an Interactive_Sign_In.

5.3. Refresh SHALL report that re-authentication is required, rather than a transient failure,
     WHEN no refresh token is sealed, WHEN the sealed Registration has expired, or WHEN Identity
     Center refuses the refresh as `InvalidGrantException`, `ExpiredTokenException`, or
     `InvalidClientException`. Renewal SHALL report the same WHEN Identity Center refuses an
     unexpired access token as `UnauthorizedException` at any call the daemon makes with that
     token — `GetRoleCredentials`, `ListAccounts`, `ListAccountRoles`, and any added later — as it
     does after a portal sign-out or a revocation. Which call the refusal arrives at says nothing
     about the remedy: the token is refused for every use, so reading it as transient would retry
     a revoked token until it expires and only then send the user to a browser, and
     `credential-retrieval-api` Requirement 8 AC 9 gives a revoked or invalidated access token
     `REAUTH_REQUIRED` wherever it surfaces. `credential/logout` keeps its own classification
     (6.1). Every other failure SHALL be transient, so the caller retries rather than asking the
     user to sign in.

5.4. A sealed sign-in with no Registration expiry — one sealed before the field existed, or one
     whose Registration carried a `clientSecretExpiresAt` of zero or less, which is how the SDK
     reports a missing value — SHALL read as expiry unknown.
     Refresh SHALL continue for it, and only Identity Center's refusal under 5.3 ends it.

5.5. A `credential/login` SHALL try unattended refresh first, and SHALL run an Interactive_Sign_In
     only when refresh reports that re-authentication is required. A transient refresh failure
     SHALL fail the login with that error rather than start an Interactive_Sign_In.

## Requirement 6: Logout

6.1. `credential/logout` of an `aws-idc-sso` credential SHALL end the sign-in at Identity Center as
     `credential-retrieval-api` Requirement 15 AC 18 specifies. The flow that created the sign-in
     SHALL NOT change how it ends. In particular, the refresh logout runs before `Logout` for an
     expired access token keeps AC 18's classification: an `InvalidClientException` there is a
     failure to end the sign-in, not a rejected token, because the access token's state at SSO is
     then unknown. 5.3 governs neither that refresh nor the `Logout` call this logout sends.

## Requirement 7: How `creds` presents the sign-in

7.1. For an `authorize_url` notification, `creds` SHALL print the URL and SHALL NOT pass it to a
     browser launcher. A launcher receives the URL in its argv, where another local user can read
     the `state` and race the callback.

7.2. For a `device_code` notification, `creds` SHALL print the verification URL and the user code,
     and MAY open the verification URL, which carries no secret. WHEN `--no-browser` is given to
     `creds login` or `creds bootstrap`, THEN `creds` SHALL print the verification URL and the user
     code and SHALL NOT pass the URL to a browser launcher. `creds login` and `creds bootstrap`
     SHALL accept the flag whatever flow the credential runs, including the ones that never launch
     a browser (7.1), so a caller that always passes it needs no knowledge of that flow. The
     re-authentication `creds get` runs on its own for a spent credential takes no flag and keeps
     the launch.

7.3. `creds bootstrap aws-idc-sso` SHALL expose `remote` as `--remote` and `callback_port` as
     `--callback-port`, and SHALL reject the two together before contacting the daemon.

7.4. WHEN a sign-in fails with `data.reason` `"auth_code_refused"` (1.7), THEN `creds` SHALL show
     the daemon's message verbatim, as `error-rendering` Requirement 2 requires, and add one line
     naming `--remote` as the remedy.

7.5. WHEN a sign-in fails with `data.reason` `"redirect_timeout"` (2.6), THEN `creds` SHALL add one
     line saying that a browser on another device needs `--remote`. `creds` SHALL key both hints on
     `data.reason` and never on message text. This is how a user whose credential moved to
     the Auth_Code_Flow on upgrade (1.5) learns the remedy.

7.6. For an `enter_account_id` or `enter_role_name` notification (4.4), `creds` SHALL prompt for
     the value and respond with it, and SHALL show the reason the step names — its own words for
     the step's reason value, and Identity Center's text where the step carries one — so the user
     learns the listing failed rather than being asked to type a value with no account or role
     list in front of them.

## Non-Goals

- **Caching the Registration across sign-ins.** A Registration is a public client that anyone may
  register, so reusing one adds no security, and caching it would add sealed state for one saved
  call per Interactive_Sign_In. The sealed Registration lives only as long as the sign-in it
  carries.
- **An authorization-code flow that works across devices.** Identity Center has no confirmation
  page for a loopback-less redirect, so a host without a local browser uses the Device_Code_Flow.
- **Choosing the flow from the environment.** The daemon does not infer a remote host from
  `SSH_CONNECTION`, a missing display, or similar. Inferring would be a silent downgrade to the
  flow that can be phished (1.6).
- **Client behavior beyond `creds`.** What another client does with an `authorize_url` URL is its
  own decision; 7.1 binds `creds` only.
- **Comparing the signed-in principal to allow every pair that person holds.**
  `credential-retrieval-api` Requirement 17, "Who signed in", rejects it: the sign-in requests
  only `sso:account:access`, so no identity token comes back, and the user name is readable only
  after brokering a pair. Widening a credential's reach from the person rather than from
  `allowed_roles` needs another OAuth scope and a security review of what that scope discloses.
- **Selecting several pairs in one sign-in's pickers.** A selection step answers with one value
  (`credential/bootstrap/respond`), and a multi-select step would be a new protocol shape. A
  client reaches the same set by signing in, calling `credential/accounts` and `credential/roles`,
  and bootstrapping again with `allowed_roles`. That second bootstrap runs the provider sign-in,
  so the set costs a second interactive login as well as the one presence approval that names
  every pair that bootstrap stores (`credential-retrieval-api` Requirement 17 AC 10). Changing `allowed_roles`
  without replacing the sign-in is `credential-config-editing`'s subject, and that spec is not in
  this tree, so no such path is specified anywhere a reader can follow.
