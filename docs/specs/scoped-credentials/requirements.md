---
status: draft
created: 2026-11-23
---

# Requirements: Scoped Credentials

## Summary

An AWS session that credsd serves carries every permission of the role or user behind it. A
consumer that needs one bucket receives the account. This spec lets the session be narrowed
before it is served, at two levels:

- **Per credential.** A credential carries a **boundary policy**. Every session served for the
  credential is narrowed by it, whoever asks and however they ask.
- **Per request.** A `credential/get` carries a **requested scope**, which narrows that one
  response further.

Both are IAM policy documents. The daemon applies each as one call to
`sts:GetScopedCredentials`, made with the session the previous step produced, so the permissions
served are `Role ∩ Boundary ∩ Requested_Scope` (`credential-retrieval-api` Glossary). Each layer
can only remove permissions. The daemon never serves a broader session in place of one it could
not narrow: when a layer fails, the request fails and says why.

## Threat model

The adversary is a process running under the uid that owns the credential, as in
`presence-gated-operations`. It can call any method the socket accepts, and read and write every
file in that uid's caller root. In a secure posture it cannot read the daemon's sealed sessions.

In a secure posture, a boundary policy holds against that adversary. It can obtain the bounded
session, which is what the boundary allows. It cannot remove or replace the boundary without
verified presence (Requirement 3.2). If it edits the boundary in `credentials.toml`, the file is
in drift and the credential is refused (`drift-detection` Requirement 1.10).

In the insecure posture a boundary gives no protection against that adversary. The sealed base
session, the enrolled presence keys, and the integrity record are all within its reach
(`presence-gated-operations` Requirement 7.8, `drift-detection`'s insecure-posture row).

A requested scope does not hold against that adversary, and is not meant to. A caller can omit
it. It exists so that an honest caller, such as an agent harness, can ask for less than the
boundary allows, one operation at a time.

Neither level recalls a session that has already been served. A scoped session shares its base
session's issue time, so revoking the role's active sessions revokes both together, but nothing
revokes a scoped session alone. Material served before a boundary change keeps its permissions
until it expires or the role's sessions are revoked.

## Terminology

- **Base session** — the temporary AWS session that a credential's source produces: an SSO role
  session, a `GetSessionToken` session, a Roles Anywhere session, a web-identity session, or a
  Sign-In session.
- **Boundary policy** — the policy document stored with a credential and applied to every session
  served for it. This is the `Boundary` of `credential-retrieval-api`, attached to the credential.
- **Requested scope** — the policy document carried by one `credential/get` request in its
  `scope` param. This is the `Requested_Scope` of `credential-retrieval-api`.
- **Scope layer** — one `sts:GetScopedCredentials` call that applies one policy document to the
  session before it.
- **Chain depth** — the number of sessions in a chain, counting the base session. STS allows a
  chain depth of at most four: the base session and at most three scope layers.
- **Normal form** — the daemon's serialization of a policy document: compact JSON with no
  whitespace outside strings and with object keys in sorted order.
- **Policy digest** — `sha256:` followed by the lowercase hex SHA-256 of a document's normal form.
- **Layer description** — the `ScopedSessionDescription` the daemon sends with a scope layer.
  STS records it in CloudTrail with the call.
- **Scopable source** — a credential source whose base session is a temporary AWS session:
  `aws-idc-sso`, `aws-iam-user`, `aws-roles-anywhere`, `aws-web-identity`, and `aws-login`.

## User Experience

What a user sees when setting, showing, replacing, and removing a boundary, when asking for a
requested scope, and when a layer fails, is in `ux.md`.

## Requirements

### Requirement 1: A policy is one IAM policy document, in normal form

**User story:** As a user, I want a policy to be judged on its content, so that the same policy
is accepted, stored, and digested the same way however I formatted it.

#### Acceptance Criteria

1.1. A boundary policy and a requested scope SHALL each be exactly one JSON object, carried in
     params as a JSON string holding the document's text as the client received it. The daemon
     validates that text itself (1.2), so a check such as the duplicate-key refusal sees what the
     user wrote and not what a client's JSON parser kept. The API SHALL NOT accept a policy as a
     JSON object, as a file path, or as a reference. A `policy` or `scope` of any other JSON type
     SHALL fail as invalid params (`-32602`). Reading a file named on the command line is the
     client's job (Requirement 4.6).

1.2. The daemon SHALL refuse a policy, with `VALIDATION_ERROR`, when any of these is true:
     - its text is not JSON, or is JSON but not an object;
     - any object in it, at any depth, has the same key twice;
     - any string in it contains a character outside U+0020 to U+00FF, other than tab, line
       feed, or carriage return;
     - its normal form is longer than 2,048 bytes.

     `VALIDATION_ERROR` is a general code, not one for scoping alone: a param that is well formed
     but whose content fails a check. Its `reason` names the check that failed. A param that is
     missing or of the wrong type is invalid params (`-32602`) instead.

1.3. The 2,048-byte limit SHALL apply to the normal form, which is what the daemon sends, and not
     to the bytes a client supplied. Whitespace and key order SHALL therefore never decide whether
     a policy is accepted.

1.4. The daemon SHALL NOT validate IAM policy grammar beyond 1.2. STS is the authority on what an
     IAM policy means. Its refusals are reported under Requirement 6.

1.5. The document the daemon sends to STS, the document it stores, and the document it digests
     SHALL all be the same normal form. Two policies with the same normal form SHALL be the same
     policy everywhere in the system.

1.6. Any later way of naming a policy other than by its document SHALL NOT be a JSON string, so
     that a string in `scope` or `policy` always means a document's text. Such a form SHALL be a
     JSON object that says what it names.

### Requirement 2: A credential may carry one boundary policy

**User story:** As the owner of a credential that an agent uses, I want every session served for
it to be narrowed by a policy I chose, so that no consumer and no request receives the role's full
authority.

#### Acceptance Criteria

2.1. A credential SHALL carry at most one boundary policy, held in its `credentials.toml` entry as
     `boundary_policy`.

2.2. A boundary policy SHALL be accepted only for a credential of a scopable source. Setting one
     on any other credential SHALL be refused with `SCOPE_UNSUPPORTED_SOURCE`. A
     `credentials.toml` entry of another source that carries `boundary_policy` SHALL be invalid
     on its own: a request for that credential SHALL fail with `CONFIG_INVALID`, naming the
     credential, and the file's other credentials SHALL be unaffected. The daemon SHALL NOT
     ignore the field, because that would serve a credential its owner believes is bounded
     without the boundary.

2.3. WHEN a credential has a boundary policy, THEN every session the daemon serves for it SHALL be
     narrowed by it. This includes a session minted for a role selected by `account_id` and
     `role_name` (`credential-retrieval-api` Requirement 17). No param SHALL skip, replace, or
     broaden the boundary (`credential-retrieval-api` Requirement 4 AC 3).

2.4. WHEN a credential has a boundary policy, THEN its base session SHALL NOT be served, by any
     method or projection.

2.5. The bounded session SHALL be shared across requests for the credential, with provenance
     `cached_shared`. It SHALL expire when the base session expires: the daemon SHALL NOT send
     `DurationSeconds`. It SHALL be minted again from each renewed base session.

2.6. After a boundary is set, replaced, or removed, the daemon SHALL NOT serve any session minted
     under the boundary state before the change. The command that makes the change SHALL tell the
     user that sessions already served keep their permissions until they expire, or until the
     role's active sessions are revoked.

2.7. `credential/bootstrap` SHALL accept an optional `boundary_policy`. A credential bootstrapped
     with one SHALL NOT be served without it at any time.

2.8. On a bootstrap over an existing credential, `boundary_policy` SHALL be one of the stored
     settings compared, by normal form, to decide whether the bootstrap is a re-authentication or
     a gated replace (`credential-retrieval-api` Requirement 17 AC 11, `aws-login-identity`
     Requirement 2.1, `aws-identity-replace` Requirement 2.1). A bootstrap that omits `boundary_policy` SHALL keep the stored one. A
     bootstrap that names one where none is stored SHALL NOT, by that alone, be a replace: as
     with `boundary/set` (3.2), a first boundary can only narrow. A bootstrap that names a
     boundary different from the stored one SHALL be a gated replace, whose approval shows the
     change as Requirement 3.3 requires, because a replacement may widen. A bootstrap SHALL NOT
     remove a boundary: removal is
     `boundary/unset` alone, so that no sign-in completes with a boundary silently gone.

### Requirement 3: A boundary is managed by three methods, and loosening it is gated

**User story:** As the owner of a credential, I want adding a boundary to be easy and loosening
one to need my presence, so that a process running as me can narrow my credential but cannot
widen it.

#### Acceptance Criteria

3.1. The daemon SHALL provide `boundary/set` (`credential`, `policy`), `boundary/unset`
     (`credential`), and `boundary/get` (`credential`). `boundary/get` SHALL return the policy
     document and its digest, or `null` for both when the credential has no boundary. Each is a
     credential-addressed method under `credential-retrieval-api` Requirement 8 AC 8.

3.2. Each method SHALL be gated as `presence-gated-operations` Requirement 1.7 lists:
     - `boundary/set` on a credential with no boundary SHALL NOT be gated. Adding a layer can only
       remove permissions.
     - `boundary/set` that replaces a different boundary SHALL be gated. The daemon cannot prove
       that one policy is narrower than another.
     - `boundary/unset` of an existing boundary SHALL be gated.
     - `boundary/set` of a policy whose normal form equals the current one, and `boundary/unset`
       on a credential with no boundary, change nothing. They SHALL succeed without writing and
       SHALL NOT be gated.

3.3. The challenge description (`presence-gated-operations` Requirement 4.1) SHALL name the
     credential and the action. For a replacement it SHALL show the new document and both
     digests. For a removal it SHALL show the current document and its digest, and say that
     sessions served for the credential will carry every permission of its role. The approver's
     view SHALL carry the same content as the requester's (`presence-gated-operations`
     Requirement 1.8 depends on the removal being stated in words).

3.4. Every write SHALL pass the drift check that `drift-detection` Requirement 5.8 requires, and
     SHALL re-seal `credentials.toml`'s snapshot.

3.5. BEFORE storing a boundary, or raising a challenge to replace one, the daemon SHALL apply the
     new policy as a trial layer to the credential's base session when one is available. WHEN the
     trial fails, THEN the daemon SHALL refuse the method with the error Requirement 6 names,
     whose remediation fits the cause (6.6), and SHALL store nothing and raise no challenge. WHEN
     no base session is available, THEN the daemon SHALL store the policy and SHALL report that
     it was not verified against AWS.

3.6. The trial of 3.5 SHALL also apply a second, pass-through layer to the trial session, allowing
     every action. WHEN STS refuses that layer with `access_denied`, THEN the daemon SHALL store
     the boundary and SHALL report that it does not allow `sts:GetScopedCredentials`, so a
     requested scope on the credential will be refused (Requirement 5.5). A boundary that forbids
     further scoping is a permitted choice, not an error. WHEN that layer fails for any other
     reason, THEN the daemon SHALL store the boundary and SHALL report that whether it allows
     further scoping was not verified. A failure that says nothing about the policy SHALL NOT be
     reported as the policy's verdict.

3.7. The decision whether a `boundary/set` is gated, and the current boundary's normal form it
     compares against, SHALL be read from the `credentials.toml` bytes that the write's drift
     check verified, under the per-caller write lock that performs the write
     (`credential-retrieval-api` Requirement 17 AC 11, `aws-login-identity` Requirement 2.6).
     The trial of 3.5 MAY run before the lock is taken. WHEN the boundary state read under the
     lock differs from the state the trial was run against, THEN the gate SHALL be evaluated again
     on the state under the lock. A first set that loses a race to another first set is then a
     replace, and is gated. The same SHALL hold for a bootstrap that names a `boundary_policy`
     (2.8). Without this, a process running as the user could not widen past the role, since any
     boundary narrows, but could silently undo the user's narrowing while the user's command
     reported success.

3.8. A `credential/bootstrap` that names a `boundary_policy` SHALL check it in two stages:
     - Before any sign-in starts, the daemon SHALL apply the checks of 1.2. A failure SHALL be
       `VALIDATION_ERROR`, and no sign-in SHALL start.
     - After the sign-in, and before anything is stored, the daemon SHALL run the trial of 3.5
       and 3.6 on the new base session. WHEN the trial fails, THEN the daemon SHALL store
       nothing, neither the credential entry nor its sealed session, and SHALL return the
       Requirement 6 error with its remediation (6.6). The user re-runs the bootstrap. WHEN only
       the pass-through layer of 3.6 fails, THEN the credential and its boundary SHALL be stored
       with the report 3.6 names.

     A bootstrap that would replace a different stored boundary (2.8) SHALL be gated at entry,
     before any sign-in starts, as any other replace is. Whether the boundary is replaced is
     decidable from the request and the stored entry alone, so nobody signs in for a change that
     approval would refuse. The trial then runs after the sign-in, as above, and the decision is
     taken again under the write lock at commit (3.7). WHEN the trial fails after the replace was
     approved, THEN nothing SHALL be stored, and the approval SHALL be spent: a re-run needs a new
     one. The rule of 3.5 that the trial runs before a challenge is raised applies to
     `boundary/set`, which has a base session before it is called. 2.7 holds throughout: nothing
     is stored before the trial passes, so the credential is never served without its boundary.

### Requirement 4: A request may narrow its own response

**User story:** As an agent harness, I want to ask for a session narrowed to one operation, so
that each step holds only what it needs.

#### Acceptance Criteria

4.1. `credential/get` SHALL accept a policy document in its `scope` param (Requirement 1), and
     SHALL apply it as a layer above the credential's boundary, when the credential has one.

4.2. A requested scope SHALL NOT be gated. It can only remove permissions.

4.3. A session narrowed by a requested scope SHALL be minted for that request, with provenance
     `minted_for_request`. The daemon SHALL NOT serve it to any other request
     (`credential-retrieval-api` Requirement 5 AC 2).

4.4. A request without `scope` SHALL receive the bounded session, or the base session when the
     credential has no boundary (`credential-retrieval-api` Requirement 4 AC 6).

4.5. A requested scope on a credential that is not of a scopable source SHALL fail with
     `SCOPE_UNSUPPORTED_SOURCE`. It SHALL NOT be ignored.

4.6. The `creds` CLI SHALL accept a policy argument as inline JSON, as `file://<path>`, or as
     `fileb://<path>`, following the AWS CLI's convention. The client SHALL read the file and
     send its text unchanged, as a string (1.1). The client SHALL NOT parse or validate the
     policy: every check is the daemon's (1.2), and its errors are the daemon's (6.5). A file
     that is not UTF-8 cannot be carried in a JSON string, so the client SHALL refuse it. The
     daemon SHALL NOT be sent a path.

### Requirement 5: Layers stack in a fixed order, within a fixed depth

**User story:** As a consumer that narrows what it receives, I want credsd to leave me room to
add my own layer.

#### Acceptance Criteria

5.1. The daemon SHALL apply layers in this order: the base session, then the boundary policy,
     then the requested scope. Each layer SHALL be one `sts:GetScopedCredentials` call made with
     the credentials of the session before it. The daemon SHALL skip a layer that has no policy.

5.2. The daemon SHALL apply at most two layers, so that a session it serves has a chain depth of
     at most three. A consumer can therefore add at least one layer of its own.

5.3. The daemon SHALL NOT merge two policies into one document. A policy grants the union of its
     statements, so merging does not intersect.

5.4. WHEN the `ScopedPoliciesCount` that STS returns for a layer differs from the number of layers
     the daemon has applied, THEN the daemon SHALL fail the request with `SCOPE_DENIED`, reason
     `unexpected_depth`, and SHALL NOT serve the session.

5.5. Each layer after the first is a call made with the session the layer before returned, so that
     session's policies, including every scope layer on it, SHALL be what authorizes the call. A
     boundary that does not allow `sts:GetScopedCredentials` therefore refuses every requested
     scope on the credential, and every layer a consumer adds. WHEN the boundary layer succeeds
     and the requested-scope layer is refused with `access_denied`, THEN the remediation SHALL
     say that the credential's boundary must allow `sts:GetScopedCredentials`.

### Requirement 6: A failed layer fails the request, and says why

**User story:** As someone whose tool just failed to get credentials, I want to be told which
policy failed, what AWS said, and what to do, so that I can fix it without reading the daemon log.

#### Acceptance Criteria

6.1. WHEN any layer fails, THEN the request SHALL fail. The daemon SHALL NOT serve the session
     from before the failed layer, or a session minted under a different boundary or scope.

     A bounded session minted under the current boundary digest, for the same credential and role
     pair, SHALL remain servable until it expires when minting its successor from a renewed base
     session fails. It is no broader than what was already served. The window is short: renewal
     begins 15 minutes before expiry, and no session is served with less than a minute left.

6.2. A failure SHALL carry one of these domain codes, which `credential-retrieval-api`
     Requirement 8 AC 2 left unnamed. Codes are additive-only (its AC 5).

     | Code | Condition | `reason` values |
     |---|---|---|
     | `VALIDATION_ERROR` | the daemon refused the document (Requirement 1.2), or STS returned `MalformedPolicyDocument` or `PackedPolicyTooLarge` | `not_json`, `not_an_object`, `duplicate_key`, `invalid_character`, `too_large`, `malformed`, `packed_too_large` |
     | `SCOPE_DENIED` | STS refused the call: the principal is not allowed `sts:GetScopedCredentials`, a service control policy or permissions boundary denies it, or the chain is too deep | `access_denied`, `depth_exceeded`, `unexpected_depth` |
     | `SCOPE_UNSUPPORTED_SOURCE` | the credential's source does not produce a temporary AWS session | — |

     STS outcomes fall into three classes, and each is handled as its class:
     - **Transient.** A throttled, unavailable, or timed-out call SHALL be retried by the STS
       client with backoff and jitter. One that still fails SHALL fail as `PROVIDER_UNAVAILABLE`,
       which is retryable.
     - **Refused.** A refusal of the request, such as `access_denied` or a `VALIDATION_ERROR`
       reason, SHALL NOT be retried: sending the same request again cannot change the answer.
     - **The calling session is invalid or expired** (`InvalidSubjectCredentials`,
       `ExpiredToken`). This SHALL NOT be reported as `access_denied`, and the same request SHALL
       NOT be sent again. The daemon SHALL discard the base session and SHALL obtain a new one
       once, unattended, as the credential's source renews. WHEN that yields a session other than
       the one rejected, THEN the daemon SHALL send the layers once more with it. WHEN the source
       cannot renew unattended, WHEN renewing yields the session just rejected, or WHEN STS rejects
       the new session too, THEN the request SHALL fail with `REAUTH_REQUIRED`.

6.3. The error data SHALL carry the `layer` (`boundary` or `scope`), the `reason`, the policy
     digest when one was computed, and a `remediation` string supplied by the daemon. For
     `access_denied` the remediation SHALL name the action `sts:GetScopedCredentials`, and SHALL
     name the principal when STS's error names it.

6.4. The error message SHALL name the credential, the layer, and the STS error code when there is
     one. It SHALL NOT contain the policy document, because a policy can name sensitive resources.

6.5. A client SHALL present the daemon's message and remediation rather than compose its own
     (`presence-gated-operations` Requirement 8.6).

6.6. Every failure fails closed (6.1). What differs between causes is what the user should do, and
     each failure's remediation SHALL say it:
     - a policy refusal (`access_denied`, `depth_exceeded`, or `VALIDATION_ERROR`): change the
       policy that was refused, or the role's permissions;
     - an invalid or expired base session: sign in again;
     - `PROVIDER_UNAVAILABLE`: try again later.

### Requirement 7: Each layer is named in CloudTrail

**User story:** As someone reading CloudTrail, I want to tell a credsd boundary from a credsd
request scope, and to match either to the daemon's audit record.

#### Acceptance Criteria

7.1. Every scope layer SHALL carry a layer description that names credsd, the layer, the
     credential, and the first 16 hex digits of the policy digest:
     `credsd boundary <credential> sha256:<16 hex>` or
     `credsd scope <credential> sha256:<16 hex>`.

7.2. A layer description SHALL NOT contain caller-supplied text, such as a `request_id`. CloudTrail
     attributes the description to the principal, so it says only what the daemon itself knows.

7.3. A layer description SHALL fit the 256-character limit for every valid credential name.

### Requirement 8: Layers go to the credential's own regional STS endpoint

#### Acceptance Criteria

8.1. Every scope layer SHALL be sent to the regional STS endpoint of the credential's own region,
     taken from its stored configuration. The daemon SHALL NOT use the global STS endpoint, which
     does not serve `GetScopedCredentials`, and SHALL NOT fall back to a default region.

8.2. The STS client SHALL be built from the daemon's outbound proxy and trust policy, like every
     other client the daemon builds.

### Requirement 9: Scoping is auditable without revealing policies

#### Acceptance Criteria

9.1. The audit record of every `credential/get` SHALL carry the boundary digest or its absence,
     whether a requested scope was supplied and its digest (`credential-retrieval-api`
     Requirement 4 AC 7), the number of layers applied, and the final `ScopedPoliciesCount`. A
     failure SHALL also carry the code, reason, and layer.

9.2. No audit record or log line SHALL contain a policy document.

9.3. `boundary/set` and `boundary/unset` SHALL be audited through the gate's record
     (`presence-gated-operations` Requirement 6), carrying the old and new digests.

## Non-Goals

- **Boundaries by identity type, and a global boundary.** A boundary applied automatically to
  every `agent` credential, or to every credential a caller holds, needs its own design: who may
  set it, whether a caller may loosen it, and how it shares the layer budget (Requirement 5.2).
  Neither is specified here.
- **Session lifetime.** The daemon never sends `DurationSeconds`. A scoped session expires with
  its base session.
- **Managed policies and named policies.** A policy is always a document (Requirement 1.1).
- **Daemon-side file resolution.** `credential-retrieval-api` Requirement 4 AC 2 permits a
  reference form resolved by the daemon. This spec does not take it. A daemon that opened a
  path a caller named would read it with the daemon's own access.
- **Recalling a served session.** A scoped session can be revoked only with its base session, by
  revoking the role's active sessions in IAM (Requirement 2.6). credsd does not do this.
- **Reusing a request-scoped session.** Each request with a `scope` is minted for that request.
- **Environment-addressed methods.** A requested scope is defined for `credential/get` only.
  `environment/*` methods are unavailable (`credential-only-addressing`), and their `scope`
  param is not specified here.

## Relationship to adjacent specs

**`credential-retrieval-api`.** This spec defines the `Boundary` and `Requested_Scope` documents
that its Glossary and Requirement 4 refer to, and settles its Open Decision 1 for a boundary held
by the credential (its Requirement 2, amended 2026-11-23). Its Requirement 17 AC 11 counts
`boundary_policy` among the settings a re-authentication compares (Requirement 2.8). It settles the grammar of `credential/get`'s `scope`
param (its Requirement 10, "Genuinely open") as one policy document, carried as a string. It
names the scope failure codes its Requirement 8 left unnamed: `SCOPE_DENIED` and
`SCOPE_UNSUPPORTED_SOURCE`, with the general `VALIDATION_ERROR` for a document the daemon or STS
refuses. Its
Requirement 2 placed the boundary on a profile. With credential-only addressing
(`credential-only-addressing`), the credential is the only place a boundary can attach.

**`aws-login-identity`.** Its Requirement 2.1 counts `boundary_policy` among the settings a
same-provider-source sign-in compares (Requirement 2.8).

**`presence-gated-operations`.** Its Requirement 1.7 lists the `boundary/set` and
`boundary/unset` rows that Requirement 3.2 states, and its Requirement 1.8 permits a gated removal
of a boundary policy.

**`drift-detection`.** Its Requirement 1.10 places a credential's boundary policy, or its absence,
in `credentials.toml`'s canonical form. Its Requirement 5.8 lists the boundary writes.

## Platform considerations

**Not a one-way door.** Nothing here depends on the operating system. The layers are STS calls
from the daemon, and file resolution happens in a client.

**One-way door, accepted: wire names.** The codes in Requirement 6.2 and the meaning of a JSON
string in `scope` and `policy` (Requirement 1.6) are permanent once released. Requirement 1.6
keeps the door open for other ways of naming a policy, by reserving the string type for documents
and leaving the object type for later forms.
