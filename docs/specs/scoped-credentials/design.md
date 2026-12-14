---
status: draft
created: 2026-11-23
---

# Design: Scoped Credentials

## Decisions

### 1. The boundary is a string field in `credentials.toml`

`boundary_policy` is a TOML string holding the policy as indented JSON, written by the daemon
through `toml_edit`:

```toml
[agent-ro]
type = "aws-idc-sso"
start_url = "https://example.awsapps.com/start"
sso_region = "us-west-2"
account_id = "123456789012"
role_name = "Developer"
identity_type = "agent"
boundary_policy = '''
{
  "Statement": [
    {
      "Action": ["s3:GetObject", "s3:ListBucket"],
      "Effect": "Allow",
      "Resource": ["arn:aws:s3:::build-artifacts", "arn:aws:s3:::build-artifacts/*"]
    }
  ],
  "Version": "2012-10-17"
}
'''
```

On load the daemon parses the string and reduces it to normal form. A hand-edit that changes only
whitespace changes nothing, and a hand-edit that changes content is drift (`drift-detection`
Requirement 1.10).

Alternatives considered:

| Option | Rejected because |
|---|---|
| A `.json` file per policy beside the credential | A plaintext file that a person writes is TOML in this repository (`AGENTS.md`, Persisted Formats). It would also be a third load-bearing file per caller, with its own snapshot and integrity-record entry, to hold a field one entry already holds. |
| A policy named by a path the user chooses | Edits to that file would bypass both the gate and drift detection, and the daemon would read a path chosen by its caller with its own access. |
| A sealed `boundary.enc` written by the daemon alone | Sealed custody is for state where a hand-edit is the attack and nothing else can catch it. Drift detection already catches a hand-edit of `credentials.toml`. The user would lose the ability to read and review the policy as a file. |
| A native TOML table | JSON is what users author, what IAM tooling validates, and what reviewers diff. Converting both ways is a second grammar for one document. |

### 2. Normal form: sorted keys, compact, duplicate keys refused

The normal form is compact JSON with every object's keys in sorted byte order, written by
`policy.rs` itself. It is not `serde_json::Value`'s serialization: `Value` sorts keys only while
`serde_json` is built without `preserve_order`, and feature unification lets any crate in the
graph turn that on. The normal form is digested, stored, and compared for drift, so a change in it
would put every bounded credential in drift. A test pins known bytes and their digest. Key order
has no meaning in an IAM policy, so sorting changes nothing STS sees.

`serde_json` keeps the last of two equal keys silently. IAM's own handling of a duplicate key
is not something the daemon should guess at. A reviewer reading the file would also see a value
the daemon discarded. The policy parser therefore uses a visitor that refuses a repeated key at
any depth, before building the `Value`.

The check can only work on text. Once a client's JSON parser has built an object, one of the two
keys is already gone. That is why the policy travels as a string (Requirement 1.1), why the client
sends a file's text without parsing it (Requirement 4.6), and why every check, and every message
about one, is the daemon's. One parser, in `policy.rs`, serves every client alike.

A failed check is `VALIDATION_ERROR`, with a `reason` naming the check. The code is general rather
than scope-specific, so a later param with a content check can reuse it. Invalid params
(`-32602`) stays the code for a param that is missing or of the wrong type, including a `policy`
or `scope` that is not a string.

The 2,048-byte limit is checked on the normal-form bytes. STS counts characters, and every
character the daemon accepts is one or two UTF-8 bytes, so a byte limit is never looser than the
STS limit.

### 3. Two layers at most, in one order

The chain is: base session, then boundary, then requested scope. Each is one
`GetScopedCredentials` call made with the credentials the step before returned. Intersection does
not depend on order. The order is fixed so that the bounded session, which every request shares,
is minted once per base session and cached. Only the requested-scope layer costs an STS call per
request.

STS allows three scope layers on a base session. Using at most two leaves one for the consumer,
so credsd's scoping adds to a consumer's own scoping rather than using it up. No base session that
a scopable source produces carries a scope layer, so the expected `ScopedPoliciesCount` is known
in advance. A mismatch means the chain is not what the daemon thinks it is, and the daemon fails
closed (Requirement 5.4).

### 4. Cache and invalidation

The credential store keeps the base session sealed, as it does for an unbounded credential, and
keeps the bounded session in memory beside it, keyed by (credential, role pair, boundary digest).
The role pair is part of the key so that a session minted for one `account_id` and `role_name`
is never served for another (`credential-retrieval-api` Requirement 17 AC 6). A lookup serves the
bounded session only when its key matches the request and the current boundary digest, so a
boundary change invalidates it without a separate eviction step. Renewal mints a new base session
and then a new bounded session from it. If the bounded mint fails, the old bounded session is
served until it expires and is never replaced by the base session (Requirement 6.1). Renewal
starts 15 minutes before expiry and a session is served only with a minute left, so this covers
an STS outage of about 14 minutes at most.

A request-scoped session is not cached.

### 5. Trial verification at set time

The commonest failure is a principal not allowed `sts:GetScopedCredentials`. A trial layer at
`boundary/set` finds that before anything depends on the boundary, while the person who set it is
still at the terminal. The trial session is discarded. A trial is skipped only when the
credential has no usable base session, such as a signed-out SSO credential. The command then says
the policy was stored but not verified.

The trial applies a second layer, `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`,
on top of the trial boundary. It allows everything, so it narrows nothing. Its only question is
whether the boundary itself allows `sts:GetScopedCredentials`, which every requested scope and
every consumer layer needs (Requirement 5.5). A boundary written as a short allow list usually
does not. The trial uses two of the three layers on a session that is then discarded. Only an
`access_denied` on the pass-through layer is read as the boundary's answer. Any other failure
there leaves the question open, and the command says so.

`boundary/set` runs in this order:

1. Run the trial against the boundary state as read without the lock.
2. Take the caller's write lock (`server/write_lock.rs`, whose `Held` proof the drift check
   demands).
3. Run the drift check, and re-read the boundary state from the bytes it verified.
4. If the state differs from the one the trial ran against, decide the gate again on the state
   under the lock (Requirement 3.7). A set that was first is now a replace and raises a challenge.
5. Store, and re-seal the snapshot (Requirement 3.4).

The trial runs outside the lock so that a slow STS call does not spend the lock's hold budget.

A bootstrap with a `boundary_policy` splits the checks around the sign-in (Requirement 3.8). The
document checks of Requirement 1.2 run before the sign-in starts, so a bad document fails in
seconds rather than after a browser flow. The trial runs after the sign-in, which is the first
point at which a base session exists. A refused trial stores nothing. The steps from 2 on then
apply as they do for `boundary/set`.

### 6. STS errors map onto three codes

| STS outcome | Code | `reason` |
|---|---|---|
| `MalformedPolicyDocument` | `VALIDATION_ERROR` | `malformed` |
| `PackedPolicyTooLarge` | `VALIDATION_ERROR` | `packed_too_large` |
| `AccessDenied`, `AccessDeniedException` | `SCOPE_DENIED` | `access_denied` |
| a refusal citing the scope-layer limit | `SCOPE_DENIED` | `depth_exceeded` |
| `InvalidSubjectCredentials`, `ExpiredToken` | discard the base session, renew it once unattended, and resend the layers only with a different session; otherwise `REAUTH_REQUIRED` (Requirement 6.2) | — |
| throttling or a transient code AWS itself names, a 5xx, a connect or read timeout, after the SDK's own retries | `PROVIDER_UNAVAILABLE`; remediation: try again later | — |
| `InsufficientSessionLifetime` | not reachable: this call never sends `DurationSeconds` | — |
| any other error | `SCOPE_DENIED` | `access_denied`, with STS's code in the message |

A code AWS itself classifies as throttling or transient is retryable wherever it arrives from:
`providers::transient_code` holds that list once, and both this classifier and `sdk_failure` read
it, so the two cannot disagree about what a retry can clear. Every other STS error, named or not,
fails closed as a denial, because retrying a refusal does not change the answer.

When STS's `AccessDenied` message names the principal (`User: arn:aws:sts::…:assumed-role/… is not
authorized to perform: sts:GetScopedCredentials`), the daemon extracts the ARN into the
remediation. The message's other text is not relayed.

### 7. Region per source

| Source | Region field |
|---|---|
| `aws-idc-sso` | `sso_region` |
| `aws-iam-user` | `region` |
| `aws-roles-anywhere` | `region`, else the region in `trust_anchor_arn` |
| `aws-web-identity` | `region` |
| `aws-login` | `region` |

Every scopable source has a region, so no default is needed. The SDK resolves the regional
endpoint, and the partition, from the region.

### 8. Layer description

`credsd boundary <credential> sha256:<16 hex>` is at most 104 characters, because a credential
name is at most 64. Sixteen hex digits (64 bits) are enough to match a CloudTrail event to the
daemon's audit record, which carries the full digest.

## Interfaces

### `credentials.toml`

| Field | Type | Sources |
|---|---|---|
| `boundary_policy` | string holding one JSON policy document | scopable sources only |

### JSON-RPC

| Method | Params | Result | Gated |
|---|---|---|---|
| `boundary/set` | `credential`, `policy` (string) | `{credential, digest, changed, verified, allows_further_scoping}` | when it replaces a different boundary |
| `boundary/unset` | `credential` | `{credential, removed}` | when a boundary exists |
| `boundary/get` | `credential` | `{credential, policy, digest}`, with `policy` and `digest` `null` when there is none | never |
| `credential/get` | `scope` (string), as well as its existing params | as before; `provenance` is `minted_for_request` when `scope` was applied | never |
| `credential/bootstrap` | `boundary_policy` (string), as well as its existing params | as before, with `boundary`: a `boundary/set` result, when one was named | as `presence-gated-operations` Requirement 1.7 states |

Each policy param is a JSON string holding the document's text, as STS's own `Policy` parameter
is (Requirement 1.1).

Error data for `VALIDATION_ERROR` and the scope codes:

```json
{
  "code": "SCOPE_DENIED",
  "reason": "access_denied",
  "layer": "boundary",
  "digest": "sha256:9f2c4e1b7a0d3c58…",
  "remediation": "allow sts:GetScopedCredentials for arn:aws:sts::123456789012:assumed-role/Developer/alice, or remove the boundary: creds boundary unset --credential agent-ro"
}
```

## File changes

| File | Change |
|---|---|
| `crates/credsd-core/src/rpc/methods.rs` | `Scope` becomes a string param the daemon validates; `BoundarySetParams`, `BoundaryUnsetParams`, `BoundaryGetParams` and their results |
| `crates/credsd-core/src/rpc/mod.rs` | `DomainCode::{ValidationError, ScopeDenied, ScopeUnsupportedSource}` |
| `crates/credsd-core/src/policy.rs` | New: duplicate-refusing parse of the received text, character check, normal form, digest |
| `crates/credsd-core/src/config/credentials.rs` | `boundary_policy` on `CredentialEntry`; source check; `CONFIG_INVALID` for that entry alone on a non-scopable source |
| `crates/credsd-core/src/config/snapshot.rs` | `canonical_credentials` adds the normal-form boundary when present |
| `crates/credsd-core/src/providers/scope.rs` | New: one `GetScopedCredentials` layer, error mapping, description, depth check |
| `crates/credsd-daemon/src/credential_store.rs` | Bounded session beside the base session, keyed by (credential, role pair, boundary digest) |
| `crates/credsd-daemon/src/server/dispatch.rs` | `boundary/*` handlers, with the gate decided under the write lock; `credential/get` applies both layers; audit fields |
| `crates/credsd-daemon/src/server/bootstrap.rs` | `boundary_policy` checked before sign-in, trial after it, nothing stored on a refused trial |
| `crates/credsd-daemon/src/server/presence.rs` | Gate rows and challenge descriptions for `boundary/set` and `boundary/unset` |
| `crates/credsd/src/main.rs` | `creds boundary set|unset|show`; `creds get --policy`; `creds bootstrap --boundary-policy`; `file://` and `fileb://` read as text and sent unparsed |
| `Cargo.toml` (credsd-core) | `aws-sdk-sts` raised to a version with `GetScopedCredentials` (1.128.0 or later) |
| `docs/api/openrpc.json`, `docs/reference/api.md`, `docs/reference/commands.md`, `docs/reference/configuration.md`, `docs/presence.md` | The methods, params, codes, field, and gate rows above |

## Facts from the AWS documentation

These are settled by the IAM User Guide ("Permissions for GetScopedCredentials", "Scope down
policies") and the STS API reference:

- Calling `GetScopedCredentials` requires `sts:GetScopedCredentials` in the caller's effective
  permissions. A scope layer is part of those permissions for the next call (Requirement 5.5).
- A session can carry at most three scope layers. A call that would add a fourth is denied.
- `ScopedSessionDescription` is 2 to 256 characters matching
  `[\u0009\u000A\u000D\u0020-\u007E\u00A1-\u00FF]*`. The Decision 8 format, with a credential name's
  characters, always matches.
- A scope down policy with no applicable `Allow` denies the request. A policy made only of `Deny`
  statements therefore denies everything (see the `ux.md` appendix).
- A same-account resource-based policy that names the session or `"*"` does not grant through a
  scope layer. The scope down policy must allow the action itself.
- A scoped session keeps the base session's `aws:TokenIssueTime`, so revoking the role's active
  sessions revokes it too.
- The CloudTrail event for `GetScopedCredentials` records the policy document in
  `requestParameters`. A policy is therefore visible to whoever reads the account's CloudTrail,
  whatever the daemon's own logs omit (Requirement 9.2).
- Scoped credentials are not accepted by Amazon MemoryDB, AWS Quick, Amazon CloudSearch, older
  Amazon Neptune engines, and older Amazon OpenSearch Service software releases.
- Services that cache AWS KMS data keys without session context may serve data that the base
  session decrypted recently, even when a scope layer removes `kms:Decrypt`.

## Open questions

- **Which sources STS accepts.** STS accepts temporary credentials and refuses IAM user and root
  credentials. Each scopable source should be checked against a live account, in particular
  `aws-login` signed in as a root user.
- **The error code for a fourth layer.** The documentation says the call is denied, not with which
  code. That decides how `depth_exceeded` is recognized.
